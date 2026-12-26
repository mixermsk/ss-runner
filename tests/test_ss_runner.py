import importlib.util
import json
import os
import tempfile
import unittest

_spec = importlib.util.spec_from_file_location(
    "ss_runner", os.path.join(os.path.dirname(__file__), "..", "ss-runner.py")
)
ss = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ss)

BASE = {
    "cert": "/etc/ssl/fullchain.pem",
    "key": "/etc/ssl/privkey.pem",
    "users": [
        {"port": 5000, "password": "secret", "method": "aes-256-cfb",
         "tls": True, "sni": "user1.example.com"},
    ],
    "services": [
        {"sni": "default", "host": "localhost", "port": 1443, "tls": True},
    ],
}


def write_conf(conf):
    fd, path = tempfile.mkstemp(suffix=".yaml")
    with os.fdopen(fd, "w") as f:
        import yaml
        yaml.safe_dump(conf, f)
    return path


class ParseConfigTests(unittest.TestCase):
    def parse(self, conf):
        return ss.parse_config(write_conf(conf))

    def test_empty_file_rejected(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        with self.assertRaises(RuntimeError):
            ss.parse_config(path)

    def test_tls_without_sni_rejected(self):
        conf = {**BASE, "users": [{**BASE["users"][0], "sni": None}]}
        conf["users"][0].pop("sni")
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_duplicate_port_rejected(self):
        conf = {**BASE, "users": [BASE["users"][0], dict(BASE["users"][0],
                                                          sni="user2.example.com")]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_duplicate_sni_rejected(self):
        conf = {**BASE, "services": [{"sni": "USER1.example.com",
                                      "host": "localhost", "port": 1443,
                                      "tls": True}]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_config_injection_rejected(self):
        conf = {**BASE, "users": [{**BASE["users"][0],
                                    "sni": "x.example.com\nbackend evil"}]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_bad_port_rejected(self):
        conf = {**BASE, "users": [{**BASE["users"][0], "port": 70000}]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_non_tls_user_needs_no_sni(self):
        conf = {**BASE, "users": [{**BASE["users"][0], "tls": False}]}
        conf["users"][0].pop("sni")
        self.assertEqual(self.parse(conf)["users"][0]["port"], 5000)

    def test_malformed_yaml_is_runtime_error(self):
        fd, path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w") as f:
            f.write("users: [unclosed\n")
        with self.assertRaises(RuntimeError):
            ss.parse_config(path)

    def test_duplicate_yaml_key_rejected(self):
        fd, path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w") as f:
            f.write("cert: /a.pem\ncert: /b.pem\nkey: /k.pem\nusers: []\n")
        with self.assertRaises(RuntimeError):
            ss.parse_config(path)

    def test_unknown_top_level_field_rejected(self):
        with self.assertRaises(RuntimeError):
            self.parse({**BASE, "passwrod": "typo"})

    def test_unknown_user_field_rejected(self):
        conf = {**BASE, "users": [{**BASE["users"][0], "passwrod": "typo"}]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_tls_must_be_bool(self):
        conf = {**BASE, "users": [{**BASE["users"][0], "tls": "yes-please"}]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_sni_validated_even_without_tls(self):
        conf = {**BASE, "users": [{**BASE["users"][0], "tls": False,
                                    "sni": "bad sni\n"}]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_non_string_sni_is_runtime_error(self):
        conf = {**BASE, "users": [{**BASE["users"][0], "tls": False, "sni": 42}]}
        with self.assertRaises(RuntimeError):
            self.parse(conf)

    def test_missing_file_is_runtime_error(self):
        with self.assertRaises(RuntimeError):
            ss.parse_config("/nonexistent/config.yaml")


class MainTests(unittest.TestCase):
    def test_bad_config_exits_2_and_logs_error(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        with self.assertLogs("ss-runner", level="ERROR"):
            self.assertEqual(ss.main(["-c", path]), 2)


class RequirementsTests(unittest.TestCase):
    def test_requirements_declares_pyyaml(self):
        path = os.path.join(os.path.dirname(__file__), "..", "requirements.txt")
        self.assertIn("PyYAML", open(path).read())


class GeneratorTests(unittest.TestCase):
    def setUp(self):
        self.conf = self.parse = ss.parse_config(write_conf(BASE))

    def test_haproxy_skips_non_tls_and_uses_unique_server_names(self):
        conf = {**BASE, "services": [
            {"sni": "plain.example.com", "host": "127.0.0.1", "port": 9000},
            {"sni": "default", "host": "localhost", "port": 1443, "tls": True},
        ]}
        parsed = ss.parse_config(write_conf(conf))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "haproxy.conf")
            ss.gen_haproxy_conf(parsed, path)
            text = open(path).read()
        self.assertNotIn("plain.example.com", text)
        self.assertIn("default_backend default", text)
        self.assertEqual(len(set(
            line.split()[1] for line in text.splitlines()
            if line.strip().startswith("server "))), 2)

    def test_gen_ss_conf_uses_passed_config(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "5000.conf")
            ss.gen_ss_conf(self.conf, BASE["users"][0], path)
            with open(path) as f:
                data = json.load(f)
            mode = oct(os.stat(path).st_mode & 0o777)
        self.assertIn("host=user1.example.com", data["plugin_opts"])
        self.assertIn("cert=/etc/ssl/fullchain.pem", data["plugin_opts"])
        self.assertEqual(mode, "0o600")


class RunSsTests(unittest.TestCase):
    def test_missing_binary_returns_nonzero_not_raise(self):
        self.assertNotEqual(ss.run_ss("/nonexistent.conf"), 0)


if __name__ == "__main__":
    unittest.main()
