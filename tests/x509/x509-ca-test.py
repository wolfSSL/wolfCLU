#!/usr/bin/env python3
"""Tests for wolfssl ca (converted from x509-ca-test.sh)."""

import os
import re
import shutil
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from wolfclu_test import WOLFSSL_BIN, CERTS_DIR, run_wolfssl, test_main

# Use absolute forward-slash paths so wolfSSL recognizes them as absolute.
# Temporary artefacts go under the build directory (CWD under automake),
# because the source tree is read-only during `make distcheck`.
_R = os.path.abspath(os.getcwd()).replace("\\", "/")
_CERTS = CERTS_DIR.replace("\\", "/")

CA_CONF = f"""\
[ ca ]
default_ca = CA_default

[ usr_cert ]

basicConstraints=CA:FALSE
nsComment            = "wolfSSL Generated Certificate using wolfSSL command line utility."
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer

[ CA_default ]

dir = {_CERTS}
database = {_R}/index.txt
new_certs_dir = {_R}

certificate = {_CERTS}/ca-cert.pem
private_key = {_CERTS}/ca-key.pem
rand_serial = yes

default_days = 365
default_md = sha256

policy = policy_any

[ policy_any]
countryName            = supplied
stateOrProvinceName    = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied
emailAddress           = optional
"""

CA_2_CONF = f"""\
[ ca ]
default_ca = CA_default

[ usr_cert ]

basicConstraints=CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer

[ CA_default ]

dir = {_CERTS}
database = {_R}/index.txt
new_certs_dir = {_R}
certificate = {_CERTS}/ca-cert.pem
private_key = {_CERTS}/ca-key.pem
RANDFILE = {_R}/rand-file-test
serial   = {_R}/serial-file-test
default_days = 365
default_md = sha256
unique_subject = yes

policy = policy_any

[ policy_any]
countryName            = supplied
stateOrProvinceName    = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied
emailAddress           = optional
"""

CA_MATCH_CONF = f"""\
[ ca ]
default_ca = CA_default

[ usr_cert ]

basicConstraints=CA:FALSE

[ CA_default ]

dir = {_CERTS}
database = {_R}/index.txt
new_certs_dir = {_R}

certificate = {_CERTS}/ca-cert.pem
private_key = {_CERTS}/ca-key.pem
rand_serial = yes

default_days = 365
default_md = sha256

policy = policy_match

[ policy_match ]
countryName            = supplied
stateOrProvinceName    = optional
organizationName       = match
organizationalUnitName = optional
commonName             = match
emailAddress           = optional

crl_dir    = {_R}/crls-test
crlnumber  = {_R}/crlnumber-test
crl        = {_CERTS}/crl.pem
"""

CA_CRL_CONF = f"""\
[ ca ]
default_ca = CA_default

[ usr_cert ]

basicConstraints=CA:FALSE

[ CA_default ]

dir = {_CERTS}
database = {_R}/index.txt
new_certs_dir = {_R}

certificate = {_CERTS}/ca-cert.pem
private_key = {_CERTS}/ca-key.pem
rand_serial = yes

default_days = 365
default_md = sha256

policy = policy_any

[ policy_any]
countryName            = supplied
stateOrProvinceName    = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied
emailAddress           = optional

crl_dir    = {_R}/crls-test
crlnumber  = {_R}/crlnumber-test
crl        = {_CERTS}/crl.pem
"""

CA_OUTDIR_CONF_TEMPLATE = f"""\
[ ca ]
default_ca = CA_default

[ CA_default ]
dir = {_CERTS}
database = {_R}/index.txt
new_certs_dir = {{new_certs_dir}}
certificate = {_CERTS}/ca-cert.pem
private_key = {_CERTS}/ca-key.pem
rand_serial = yes
default_days = 365
default_md = sha256
policy = policy_any

[ policy_any ]
countryName            = supplied
stateOrProvinceName    = optional
organizationName       = optional
organizationalUnitName = optional
commonName             = supplied
emailAddress           = optional
"""


def _tmp(name):
    """Return an absolute path for a temp file in the current working directory.

    Tests run from the build directory, which may differ from the source
    tree (e.g. under `make distcheck`, where the srcdir is read-only).
    Uses forward slashes so wolfSSL's path handling recognizes the path
    as absolute on Windows (it checks for leading '/')."""
    return os.path.abspath(os.path.join(os.getcwd(), name)).replace("\\", "/")


def _cleanup(*files):
    for f in files:
        if os.path.isdir(f):
            shutil.rmtree(f, ignore_errors=True)
        elif os.path.exists(f):
            os.remove(f)


def _touch(path):
    with open(path, "a"):
        pass


def _has_altextend():
    """Check whether chimera cert (altextend) support is available."""
    r = run_wolfssl("ca", "-help")
    combined = r.stdout + r.stderr
    return "altextend" in combined


class TestCAHelp(unittest.TestCase):
    """ca -h and -help should succeed."""

    def test_ca_h(self):
        r = run_wolfssl("ca", "-h")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_ca_help(self):
        r = run_wolfssl("ca", "-help")
        self.assertEqual(r.returncode, 0, r.stderr)



class TestCASelfSign(unittest.TestCase):
    """ca -selfsign tests."""

    @classmethod
    def setUpClass(cls):
        cls.conf = _tmp("ca_selfsign.conf")
        with open(cls.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF)
        _touch(_tmp("index.txt"))
        cls.csr = _tmp("ca_selfsign.csr")
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "/O=wolfSSL/C=US/ST=MT/L=Bozeman/CN=wolfSSL/OU=org-unit",
                        "-out", cls.csr)
        assert r.returncode == 0, "CSR creation failed: " + r.stderr

    @classmethod
    def tearDownClass(cls):
        _cleanup(cls.conf, cls.csr, _tmp("index.txt"))

    def _clean(self, *files):
        for f in files:
            self.addCleanup(lambda p=f: _cleanup(p))

    def test_bad_config_fails(self):
        """Reading nonexistent config file should fail."""
        r = run_wolfssl("ca", "-config", _tmp("ca-example.conf"),
                        "-in", self.csr, "-out", "tmp_bad.pem",
                        "-md", "sha256", "-selfsign",
                        "-keyfile", os.path.join(CERTS_DIR, "ca-key.pem"))
        self._clean(_tmp("tmp_bad.pem"))
        self.assertNotEqual(r.returncode, 0)

    def test_selfsign_key_mismatch_fails(self):
        """selfsign with wrong key (ca-key vs server-key CSR) should fail."""
        out_name = "tmp_selfsign_mm.pem"
        out = _tmp(out_name)
        self._clean(out)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name,
                        "-md", "sha256", "-selfsign",
                        "-keyfile", os.path.join(CERTS_DIR, "ca-key.pem"))
        self.assertNotEqual(r.returncode, 0)

    def test_selfsign_correct_key(self):
        """selfsign with matching key succeeds, subject == issuer."""
        out_name = "test_ca_selfsign.pem"
        out = _tmp(out_name)
        self._clean(out)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name,
                        "-md", "sha256", "-selfsign",
                        "-keyfile",
                        os.path.join(CERTS_DIR, "server-key.pem"))
        self.assertEqual(r.returncode, 0, r.stderr)

        subj = run_wolfssl("x509", "-in", out, "-subject", "-noout")
        issu = run_wolfssl("x509", "-in", out, "-issuer", "-noout")
        self.assertEqual(subj.stdout.strip(), issu.stdout.strip(),
                         "subject and issuer mismatch on self-signed cert")

    def test_selfsign_verify_fails_wrong_ca(self):
        """Self-signed cert should not verify with unrelated CAs."""
        out_name = "test_ca_selfsign_vf.pem"
        out = _tmp(out_name)
        self._clean(out)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name,
                        "-md", "sha256", "-selfsign",
                        "-keyfile",
                        os.path.join(CERTS_DIR, "server-key.pem"))
        self.assertEqual(r.returncode, 0, r.stderr)

        r1 = run_wolfssl("verify", "-CAfile",
                         os.path.join(CERTS_DIR, "server-cert.pem"), out)
        self.assertNotEqual(r1.returncode, 0)

        r2 = run_wolfssl("verify", "-CAfile",
                         os.path.join(CERTS_DIR, "ca-cert.pem"), out)
        self.assertNotEqual(r2.returncode, 0)



class TestCACreateAndVerify(unittest.TestCase):
    """ca certificate creation and verification."""

    @classmethod
    def setUpClass(cls):
        cls.conf = _tmp("ca_create.conf")
        with open(cls.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF)
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        cls.csr = _tmp("ca_create.csr")
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "/O=wolfSSL/C=US/ST=MT/L=Bozeman/CN=wolfSSL/OU=org-unit",
                        "-out", cls.csr)
        assert r.returncode == 0, "CSR creation failed: " + r.stderr

    @classmethod
    def tearDownClass(cls):
        _cleanup(cls.conf, cls.csr, _tmp("index.txt"))

    def _clean(self, *files):
        for f in files:
            self.addCleanup(lambda p=f: _cleanup(p))

    def test_create_and_verify(self):
        """Create cert and verify with CA."""
        out_name = "test_ca_cv.pem"
        out = _tmp(out_name)
        self._clean(out)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name)
        self.assertEqual(r.returncode, 0, r.stderr)

        r2 = run_wolfssl("verify", "-CAfile",
                         os.path.join(CERTS_DIR, "ca-cert.pem"), out)
        self.assertEqual(r2.returncode, 0, r2.stderr)



class TestCAOverrideConfig(unittest.TestCase):
    """Override config options with command-line flags."""

    @classmethod
    def setUpClass(cls):
        cls.conf = _tmp("ca_override.conf")
        with open(cls.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF)
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        cls.csr = _tmp("ca_override.csr")
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "/O=wolfSSL/C=US/ST=MT/L=Bozeman/CN=wolfSSL/OU=org-unit",
                        "-out", cls.csr)
        assert r.returncode == 0, "CSR creation failed: " + r.stderr

    @classmethod
    def tearDownClass(cls):
        _cleanup(cls.conf, cls.csr, _tmp("index.txt"))

    def _clean(self, *files):
        for f in files:
            self.addCleanup(lambda p=f: _cleanup(p))

    def test_override_extensions_md_days_cert_keyfile(self):
        """Override -extensions, -md, -days, -cert, -keyfile."""
        out_name = "test_ca_override.pem"
        out = _tmp(out_name)
        self._clean(out)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name,
                        "-extensions", "usr_cert",
                        "-md", "sha512",
                        "-days", "3650",
                        "-cert",
                        os.path.join(CERTS_DIR, "ca-ecc-cert.pem"),
                        "-keyfile",
                        os.path.join(CERTS_DIR, "ca-ecc-key.pem"))
        self.assertEqual(r.returncode, 0, r.stderr)



class TestCAKeyMismatch(unittest.TestCase):
    """ca with mismatched key should fail."""

    @classmethod
    def setUpClass(cls):
        cls.conf = _tmp("ca_keymm.conf")
        with open(cls.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF)
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        cls.csr = _tmp("ca_keymm.csr")
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "/O=wolfSSL/C=US/ST=MT/L=Bozeman/CN=wolfSSL/OU=org-unit",
                        "-out", cls.csr)
        assert r.returncode == 0, "CSR creation failed: " + r.stderr

    @classmethod
    def tearDownClass(cls):
        _cleanup(cls.conf, cls.csr, _tmp("index.txt"))

    def test_key_mismatch(self):
        out_name = "test_ca_km.pem"
        out = _tmp(out_name)
        self.addCleanup(lambda: _cleanup(out))
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name,
                        "-keyfile",
                        os.path.join(CERTS_DIR, "ecc-key.pem"))
        self.assertNotEqual(r.returncode, 0)

    def test_bad_request_after_ca_load_no_leak(self):
        """CA cert and key load, then the request fails to parse. Under
        ASan the loaded cert and key must not be reported as leaked."""
        junk = _tmp("ca_junk.csr")
        with open(junk, "w", encoding="utf-8") as f:
            f.write("not a certificate request\n")
        self.addCleanup(lambda: _cleanup(junk))
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", junk, "-out", "test_ca_junk.pem",
                        "-cert", os.path.join(CERTS_DIR, "ca-cert.pem"),
                        "-keyfile", os.path.join(CERTS_DIR, "ca-key.pem"))
        self.addCleanup(lambda: _cleanup(_tmp("test_ca_junk.pem")))
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("LeakSanitizer", r.stderr)



class TestCAUniqueSubjectAndSerial(unittest.TestCase):
    """unique_subject enforcement and serial number handling."""

    def setUp(self):
        self.conf = _tmp("ca_uniq.conf")
        with open(self.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_2_CONF)
        _cleanup(_tmp("index.txt"), _tmp("serial-file-test"),
                 _tmp("rand-file-test"))
        _touch(_tmp("index.txt"))
        with open(_tmp("serial-file-test"), "w") as f:
            f.write("01\n")
        _touch(_tmp("rand-file-test"))
        self.csr = _tmp("ca_uniq.csr")
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "/O=wolfSSL/C=US/ST=MT/L=Bozeman/CN=wolfSSL/OU=org-unit",
                        "-out", self.csr)
        assert r.returncode == 0, "CSR creation failed: " + r.stderr

    def tearDown(self):
        _cleanup(self.conf, self.csr, _tmp("index.txt"),
                 _tmp("serial-file-test"), _tmp("rand-file-test"))

    def _clean(self, *files):
        for f in files:
            self.addCleanup(lambda p=f: _cleanup(p))

    def test_unique_subject_fail(self):
        """Creating same subject twice with unique_subject=yes should fail."""
        out_name = "test_ca_uniq.pem"
        out = _tmp(out_name)
        self._clean(out)
        # First cert succeeds
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name)
        self.assertEqual(r.returncode, 0, r.stderr)
        # Second with same subject should fail
        r2 = run_wolfssl("ca", "-config", self.conf,
                         "-in", self.csr, "-out", out_name)
        self.assertNotEqual(r2.returncode, 0)

    def test_serial_number(self):
        """First cert should have serial=01."""
        out_name = "test_ca_serial.pem"
        out = _tmp(out_name)
        self._clean(out)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name)
        self.assertEqual(r.returncode, 0, r.stderr)

        r2 = run_wolfssl("x509", "-in", out, "-noout", "-serial")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r2.stdout.strip(), "serial=01")

    def test_serial_increment(self):
        """Second cert should have serial=02."""
        out1_name = "test_ca_serial1.pem"
        out2_name = "test_ca_serial2.pem"
        out1 = _tmp(out1_name)
        out2 = _tmp(out2_name)
        self._clean(out1, out2)

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out1_name)
        self.assertEqual(r.returncode, 0, r.stderr)

        # Reset index for unique_subject
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out2_name)
        self.assertEqual(r.returncode, 0, r.stderr)

        r2 = run_wolfssl("x509", "-in", out2, "-noout", "-serial")
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertEqual(r2.stdout.strip(), "serial=02")

    def test_rand_file_written(self):
        """Rand file should be 256 bytes after cert creation."""
        out_name = "test_ca_rand.pem"
        out = _tmp(out_name)
        self._clean(out)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out_name)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(_tmp("rand-file-test")))
        size = os.path.getsize(_tmp("rand-file-test"))
        self.assertEqual(size, 256,
                         "rand file is {} bytes, expected 256".format(size))

    def test_rand_file_changes(self):
        """Rand file should change between cert creations."""
        out1_name = "test_ca_randc1.pem"
        out2_name = "test_ca_randc2.pem"
        out1 = _tmp(out1_name)
        out2 = _tmp(out2_name)
        self._clean(out1, out2)

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out1_name)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(_tmp("rand-file-test"), "rb") as f:
            rand1 = f.read()

        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", out2_name)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(_tmp("rand-file-test"), "rb") as f:
            rand2 = f.read()

        self.assertNotEqual(rand1, rand2, "rand file did not change")



class TestCAPolicy(unittest.TestCase):
    """Policy section enforcement."""

    @classmethod
    def setUpClass(cls):
        cls.conf = _tmp("ca_policy.conf")
        cls.match_conf = _tmp("ca_policy_match.conf")
        with open(cls.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF)
        with open(cls.match_conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_MATCH_CONF)

    @classmethod
    def tearDownClass(cls):
        _cleanup(cls.conf, cls.match_conf)

    def setUp(self):
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))

    def tearDown(self):
        _cleanup(_tmp("index.txt"))

    def _clean(self, *files):
        for f in files:
            self.addCleanup(lambda p=f: _cleanup(p))

    def test_no_common_name_supplied_fails(self):
        """CSR without commonName should fail when policy requires 'supplied'."""
        csr = _tmp("ca_pol_nocn.csr")
        out_name = "ca_pol_nocn.pem"
        out = _tmp(out_name)
        self._clean(csr, out)
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfSSL/C=US/ST=MT/L=Bozeman/OU=org-unit",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", csr, "-out", out_name,
                        "-md", "sha256",
                        "-keyfile", os.path.join(CERTS_DIR, "ca-key.pem"))
        self.assertNotEqual(r.returncode, 0)

    def test_no_common_name_match_fails(self):
        """CSR without commonName should also fail with match policy."""
        csr = _tmp("ca_pol_nocnm.csr")
        out_name = "ca_pol_nocnm.pem"
        out = _tmp(out_name)
        self._clean(csr, out)
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfSSL/C=US/ST=MT/L=Bozeman/OU=org-unit",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_wolfssl("ca", "-config", self.match_conf,
                        "-in", csr, "-out", out_name,
                        "-md", "sha256",
                        "-keyfile", os.path.join(CERTS_DIR, "ca-key.pem"))
        self.assertNotEqual(r.returncode, 0)

    def test_common_name_supplied_succeeds(self):
        """CSR with commonName should pass policy_any."""
        csr = _tmp("ca_pol_cn.csr")
        out_name = "ca_pol_cn.pem"
        out = _tmp(out_name)
        self._clean(csr, out)
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "O=Sawtooth/CN=www.wolfclu.com/C=US/ST=MT/L=Bozeman/OU=org-unit",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", csr, "-out", out_name,
                        "-md", "sha256",
                        "-keyfile", os.path.join(CERTS_DIR, "ca-key.pem"))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_common_name_mismatch_fails(self):
        """CSR with non-matching commonName should fail policy_match."""
        csr = _tmp("ca_pol_cnmm.csr")
        out_name = "ca_pol_cnmm.pem"
        out = _tmp(out_name)
        self._clean(csr, out)
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "O=Sawtooth/CN=www.wolfclu.com/C=US/ST=MT/L=Bozeman/OU=org-unit",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_wolfssl("ca", "-config", self.match_conf,
                        "-in", csr, "-out", out_name,
                        "-md", "sha256",
                        "-keyfile", os.path.join(CERTS_DIR, "ca-key.pem"))
        self.assertNotEqual(r.returncode, 0)



class TestCAChimera(unittest.TestCase):
    """Chimera certificate (altextend) tests."""

    @classmethod
    def setUpClass(cls):
        if not _has_altextend():
            raise unittest.SkipTest("altextend not available")
        cls.conf = _tmp("ca_chimera.conf")
        with open(cls.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF)

    @classmethod
    def tearDownClass(cls):
        _cleanup(cls.conf)

    def setUp(self):
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))

    def tearDown(self):
        _cleanup(_tmp("index.txt"))

    def _clean(self, *files):
        for f in files:
            self.addCleanup(lambda p=f: _cleanup(p))

    def test_chimera_cert(self):
        """Create chimera (alt-extended) certificate chain."""
        ca_cert_name = "tmp_chimera_ca.pem"
        ca_chimera_name = "tmp_chimera_ca_chimera.pem"
        server_cert_name = "tmp_chimera_server.pem"
        server_chimera_name = "tmp_chimera_server_chimera.pem"
        ca_cert = _tmp(ca_cert_name)
        ca_chimera = _tmp(ca_chimera_name)
        server_csr = _tmp("tmp_chimera_server.csr")
        server_cert = _tmp(server_cert_name)
        server_chimera = _tmp(server_chimera_name)
        self._clean(ca_cert, ca_chimera, server_csr, server_cert,
                    server_chimera)

        r = run_wolfssl("req", "-new", "-x509",
                        "-key", os.path.join(CERTS_DIR, "ca-ecc-key.pem"),
                        "-subj",
                        "O=org-A/C=US/ST=WA/L=Seattle/CN=A/OU=org-unit-A",
                        "-out", ca_cert, "-outform", "PEM")
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("ca", "-altextend", "-in", ca_cert,
                        "-keyfile", os.path.join(CERTS_DIR, "ca-ecc-key.pem"),
                        "-altkey",
                        os.path.join(CERTS_DIR, "ca-mldsa44-key.pem"),
                        "-altpub",
                        os.path.join(CERTS_DIR, "ca-mldsa44-keyPub.pem"),
                        "-out", ca_chimera_name)
        self.assertEqual(r.returncode, 0, r.stderr)

        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))

        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-ecc-key.pem"),
                        "-subj",
                        "O=org-B/C=US/ST=WA/L=Seattle/CN=B/OU=org-unit-B",
                        "-out", server_csr, "-outform", "PEM")
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("ca", "-in", server_csr,
                        "-keyfile", os.path.join(CERTS_DIR, "ca-ecc-key.pem"),
                        "-cert", ca_cert, "-out", server_cert_name)
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl(
            "ca", "-altextend", "-in", server_cert,
            "-keyfile", os.path.join(CERTS_DIR, "ca-ecc-key.pem"),
            "-altkey", os.path.join(CERTS_DIR, "ca-mldsa44-key.pem"),
            "-altpub",
            os.path.join(CERTS_DIR, "server-mldsa44-keyPub.pem"),
            "-subjkey", os.path.join(CERTS_DIR, "server-ecc-key.pem"),
            "-cert", ca_chimera, "-out", server_chimera_name)
        self.assertEqual(r.returncode, 0, r.stderr)



class TestCAOutdirPath(unittest.TestCase):
    """Test path concatenation for -out with new_certs_dir."""

    def setUp(self):
        self.outdir = _tmp("outdir-test")
        self.outdir_certs = (self.outdir + "/certs")
        os.makedirs(self.outdir_certs, exist_ok=True)
        self.conf = _tmp("ca_outdir.conf")
        with open(self.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_OUTDIR_CONF_TEMPLATE.format(
                new_certs_dir=self.outdir_certs))
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.csr = _tmp("ca_outdir.csr")
        r = run_wolfssl("req", "-key",
                        os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj",
                        "/O=wolfSSL/C=US/ST=MT/L=Bozeman/CN=wolfSSL/OU=org-unit",
                        "-out", self.csr)
        assert r.returncode == 0, "CSR creation failed: " + r.stderr

    def tearDown(self):
        _cleanup(self.conf, self.csr, _tmp("index.txt"), self.outdir)

    def test_absolute_out_path(self):
        """Absolute -out path should override new_certs_dir."""
        abs_out = (self.outdir + "/absolute-out.pem")
        self.addCleanup(lambda: _cleanup(abs_out))

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", abs_out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(abs_out),
                        "File not found at {}".format(abs_out))

        # The file at the absolute location is the correct one;
        # just verify it was created (already checked above).

    @unittest.skipUnless(sys.platform == "win32", "Windows drive-letter test")
    def test_absolute_drive_letter_out_path(self):
        """On Windows, drive-letter paths (C:\\...) are treated as absolute."""
        import tempfile
        abs_out = os.path.join(tempfile.gettempdir(),
                               "wolfclu_test_abs.pem").replace("\\", "/")
        self.addCleanup(lambda: _cleanup(abs_out))

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", abs_out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(abs_out),
                        "File not found at {}".format(abs_out))

    @unittest.skipUnless(sys.platform == "win32", "Windows backslash test")
    def test_absolute_backslash_out_path(self):
        """On Windows, backslash paths (\\\\...) are treated as absolute."""
        import tempfile
        abs_out = os.path.join(tempfile.gettempdir(),
                               "wolfclu_test_abs_bs.pem")
        self.addCleanup(lambda: _cleanup(abs_out))

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", abs_out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(os.path.isfile(abs_out),
                        "File not found at {}".format(abs_out))

    def test_relative_out_path(self):
        """Relative -out path should be appended to new_certs_dir."""
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))

        r = run_wolfssl("ca", "-config", self.conf,
                        "-in", self.csr, "-out", "relative-out.pem")
        self.assertEqual(r.returncode, 0, r.stderr)

        expected = os.path.join(self.outdir_certs, "relative-out.pem")
        self.assertTrue(os.path.isfile(expected),
                        "File not found at {}".format(expected))


class TestCANoKey(unittest.TestCase):
    """ca with no CA private key must fail and write nothing."""

    def test_no_ca_key_fails(self):
        csr = _tmp("tmp_nokey.csr")
        out = _tmp("tmp_nokey_cert.pem")
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.addCleanup(_cleanup, _tmp("index.txt"), csr, out)

        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=nokey",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("ca", "-in", csr,
                        "-cert", os.path.join(CERTS_DIR, "ca-cert.pem"),
                        "-out", out)
        self.assertNotEqual(r.returncode, 0, "ca without a key must fail")
        self.assertIn("No CA private key set for signing",
                      r.stdout + r.stderr)
        self.assertFalse(os.path.exists(out),
                         "no certificate may be written on failure")


def _fixture_ca_usable(key):
    """True if this wolfSSL can sign a self-signed CA cert with a private-only
    ML-DSA key. The fixtures are seed-form, which wolfSSL completes itself, so
    this holds on builds with or without the derive API."""
    cert = _tmp("tmp_mldsa_probe_cert.pem")
    try:
        r = run_wolfssl("req", "-new", "-x509", "-key", key,
                        "-subj", "O=wolfCLU-Test/C=US/CN=probe",
                        "-days", "1", "-out", cert)
        return r.returncode == 0
    finally:
        _cleanup(cert)


def _mldsa_can_derive():
    """True if this build can give an ML-DSA key its public key
    (wc_MlDsaKey_MakePublicKey, detected by the configure probe)."""
    config_log = os.path.join(".", "config.log")
    if not os.path.isfile(config_log):
        return False
    with open(config_log, "r") as f:
        return "-DWOLFCLU_HAVE_MLDSA_DERIVE_PUB" in f.read()


class TestCABadPrivateKeyPath(unittest.TestCase):
    """A CA config whose private_key cannot be opened must fail cleanly.

    The failure path used to free the config twice, which crashed the
    process; the exit status is checked so a crash shows up as a failure.
    """

    def test_missing_private_key_file_fails_cleanly(self):
        csr = _tmp("tmp_badkey.csr")
        conf = _tmp("tmp_badkey.conf")
        out = _tmp("tmp_badkey_cert.pem")
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.addCleanup(_cleanup, _tmp("index.txt"), csr, conf, out)

        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=badkey",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)

        with open(conf, "w") as f:
            f.write("[ ca ]\ndefault_ca = CA_default\n\n"
                    "[ CA_default ]\n"
                    "dir = {d}\n"
                    "database = {idx}\n"
                    "new_certs_dir = {d}\n"
                    "certificate = {cert}\n"
                    "private_key = {d}/does-not-exist.pem\n"
                    "rand_serial = yes\n"
                    "default_days = 30\n"
                    "default_md = sha256\n"
                    "policy = policy_any\n\n"
                    "[ policy_any ]\ncommonName = supplied\n".format(
                        d=_R, idx=_tmp("index.txt"),
                        cert=os.path.join(CERTS_DIR, "ca-cert.pem")))

        r = run_wolfssl("ca", "-config", conf, "-in", csr, "-out", out,
                        "-md", "sha256")
        # wolfCLU's own error exit is -1, i.e. 255 in the low byte. An ASan
        # report exits 1 and a crash exits by signal, so either fails here.
        self.assertEqual(r.returncode & 0xFF, 255,
                         "expected wolfCLU's error exit, got %d" % r.returncode)
        self.assertIn("Unable to open private key file", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(out))


class TestCAMlDsa(unittest.TestCase):
    """ca signing with an ML-DSA CA key.

    The CA keys are checked-in seed-form fixtures. Tests that sign with them
    run only where a probe shows this wolfSSL can use them.
    """

    CA_KEY = os.path.join(CERTS_DIR, "mldsa", "mldsa44-key.pem")

    @classmethod
    def setUpClass(cls):
        r = run_wolfssl("genkey", "-h")
        if "ml-dsa" not in (r.stdout + r.stderr):
            raise unittest.SkipTest("ML-DSA support not compiled in")
        # wolfSSL signs X.509 with ML-DSA from 5.9.4 on
        r = run_wolfssl("version")
        m = re.search(r"wolfSSL version (\d+)\.(\d+)\.(\d+)",
                      r.stdout + r.stderr)
        if m is None or tuple(int(v) for v in m.groups()) < (5, 9, 4):
            raise unittest.SkipTest("ML-DSA X.509 signing needs wolfSSL 5.9.4")
        cls.fixture_ok = _fixture_ca_usable(cls.CA_KEY)

    def setUp(self):
        # The genkey test makes its own keys and needs no fixture CA.
        if self._testMethodName == "test_genkey_mldsa_ca_sign":
            return
        if not self.fixture_ok:
            self.skipTest("wolfSSL cannot sign with the fixture CA key")
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.ca_cert = _tmp("tmp_mldsa_ca_cert.pem")
        self.csr = _tmp("tmp_mldsa_server.csr")
        self.addCleanup(_cleanup, _tmp("index.txt"), self.ca_cert, self.csr)

        r = run_wolfssl("req", "-new", "-x509", "-key", self.CA_KEY,
                        "-subj", "O=wolfCLU-Test/C=US/CN=MLDSA-Test-CA",
                        "-days", "30", "-out", self.ca_cert)
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=mldsa-server",
                        "-out", self.csr)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_mldsa_ca_sign_server_cert(self):
        """An ML-DSA CA signs a CSR into a cert that verifies against it."""
        out = _tmp("tmp_mldsa_server_cert.pem")
        self.addCleanup(_cleanup, out)

        r = run_wolfssl("ca", "-in", self.csr, "-keyfile", self.CA_KEY,
                        "-cert", self.ca_cert, "-out", out, "-days", "30")
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("x509", "-in", out, "-issuer", "-noout")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("MLDSA-Test-CA", r.stdout)

        r = run_wolfssl("verify", "-CAfile", self.ca_cert, out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_mldsa_ca_wrong_key_fails(self):
        """A key that does not match the ML-DSA CA cert is refused."""
        other = _tmp("tmp_mldsa_other")
        out = _tmp("tmp_mldsa_bad_cert.pem")
        self.addCleanup(_cleanup, other + ".priv", other + ".pub", out)

        r = run_wolfssl("genkey", "ml-dsa", "-level", "2", "-out", other,
                        "-output", "keypair", "-outform", "PEM")
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("ca", "-in", self.csr, "-keyfile", other + ".priv",
                        "-cert", self.ca_cert, "-out", out, "-days", "30")
        self.assertNotEqual(r.returncode, 0,
                            "signing with a mismatched key must fail")
        self.assertIn("Private key does not match with CA",
                      r.stdout + r.stderr)
        self.assertFalse(os.path.exists(out),
                         "no certificate may be written on failure")

    def test_mldsa_ca_from_config(self):
        """The CA key and cert can come from private_key/certificate."""
        conf = _tmp("tmp_mldsa_ca.conf")
        out = _tmp("tmp_mldsa_conf_cert.pem")
        self.addCleanup(_cleanup, conf, out)
        with open(conf, "w") as f:
            f.write(CA_CONF.replace(
                f"certificate = {_CERTS}/ca-cert.pem",
                f"certificate = {self.ca_cert}").replace(
                f"private_key = {_CERTS}/ca-key.pem",
                f"private_key = {self.CA_KEY}"))

        r = run_wolfssl("ca", "-config", conf, "-in", self.csr,
                        "-out", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        r = run_wolfssl("verify", "-CAfile", self.ca_cert, out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def _genkey(self, base, level):
        self.addCleanup(_cleanup, base + ".priv", base + ".pub")
        r = run_wolfssl("genkey", "ml-dsa", "-level", level, "-out", base,
                        "-output", "keypair", "-outform", "PEM")
        self.assertEqual(r.returncode, 0, r.stderr)
        return base + ".priv"

    def test_genkey_mldsa_ca_sign(self):
        """genkey keys can make and use an ML-DSA CA when the public key
        can be derived; otherwise req refuses them and writes nothing."""
        ca_key = self._genkey(_tmp("tmp_mldsa_gen_ca"), "5")
        srv_key = self._genkey(_tmp("tmp_mldsa_gen_srv"), "2")
        ca_cert = _tmp("tmp_mldsa_gen_ca_cert.pem")
        csr = _tmp("tmp_mldsa_gen_srv.csr")
        out = _tmp("tmp_mldsa_gen_srv_cert.pem")
        self.addCleanup(_cleanup, ca_cert, csr, out)

        r = run_wolfssl("req", "-new", "-x509", "-key", ca_key,
                        "-subj", "O=wolfCLU-Test/C=US/CN=MLDSA-Gen-CA",
                        "-days", "30", "-out", ca_cert)
        if not _mldsa_can_derive():
            self.assertNotEqual(r.returncode, 0,
                                "a key without its public key must fail")
            self.assertFalse(os.path.exists(ca_cert),
                             "no certificate may be written on failure")
            return
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("req", "-new", "-key", srv_key,
                        "-subj", "O=wolfCLU-Test/C=US/CN=mldsa-gen-server",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("ca", "-in", csr, "-keyfile", ca_key,
                        "-cert", ca_cert, "-out", out, "-days", "30")
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("x509", "-in", out, "-text", "-noout")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("MLDSA-Gen-CA", r.stdout)
        self.assertIn("Signature Algorithm: ML-DSA 87", r.stdout)
        self.assertIn("ML-DSA 44 Public-Key", r.stdout)

        r = run_wolfssl("verify", "-CAfile", ca_cert, out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_mldsa87_ca_sign(self):
        """A level 5 CA key signs with ML-DSA 87."""
        key = _tmp("tmp_mldsa87_key.pem")
        ca_cert = _tmp("tmp_mldsa87_ca_cert.pem")
        out = _tmp("tmp_mldsa87_server_cert.pem")
        self.addCleanup(_cleanup, key, ca_cert, out)
        r = run_wolfssl("pkey", "-inform", "DER", "-in",
                        os.path.join(CERTS_DIR, "mldsa", "mldsa87_seed-only.der"),
                        "-out", key)
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("req", "-new", "-x509", "-key", key,
                        "-subj", "O=wolfCLU-Test/C=US/CN=MLDSA87-Test-CA",
                        "-days", "30", "-out", ca_cert)
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("ca", "-in", self.csr, "-keyfile", key,
                        "-cert", ca_cert, "-out", out, "-days", "30")
        self.assertEqual(r.returncode, 0, r.stderr)

        r = run_wolfssl("x509", "-in", out, "-text", "-noout")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Signature Algorithm: ML-DSA 87", r.stdout)

        r = run_wolfssl("verify", "-CAfile", ca_cert, out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    test_main()
