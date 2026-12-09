#!/usr/bin/env python3
"""Tests for wolfssl ca (converted from x509-ca-test.sh)."""

import base64
import os
import re
import shutil
import subprocess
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


_DERIVE = {}


def _require_mldsa_x509():
    """Skip unless this wolfSSL can sign X.509 with ML-DSA (5.9.4 on)."""
    r = run_wolfssl("genkey", "-h")
    if "ml-dsa" not in (r.stdout + r.stderr):
        raise unittest.SkipTest("ML-DSA support not compiled in")
    r = run_wolfssl("version")
    m = re.search(r"wolfSSL version (\d+)\.(\d+)\.(\d+)", r.stdout + r.stderr)
    if m is None or tuple(int(v) for v in m.groups()) < (5, 9, 4):
        raise unittest.SkipTest("ML-DSA X.509 signing needs wolfSSL 5.9.4")


def _mldsa_can_derive():
    """True if this build can give a genkey (private-only) ML-DSA key its
    public key. A `make check` run gets the answer configure computed, and a
    build that really lost the feature then fails the tests. Without that
    (IDE builds, or running the script directly) the binary is asked: pkey
    -pubout on a genkey key, which req and ca use the same way."""
    flag = os.environ.get("WOLFCLU_MLDSA_DERIVE")
    if flag in ("0", "1"):
        return flag == "1"
    if "ok" not in _DERIVE:
        base = _tmp("tmp_mldsa_probe")
        try:
            r = run_wolfssl("genkey", "ml-dsa", "-level", "2", "-out", base,
                            "-output", "keypair", "-outform", "PEM")
            ok = r.returncode == 0
            if ok:
                r = run_wolfssl("pkey", "-in", base + ".priv", "-pubout",
                                "-out", base + "_der.pem")
                ok = r.returncode == 0
            _DERIVE["ok"] = ok
        finally:
            _cleanup(base + ".priv", base + ".pub", base + "_der.pem")
    return _DERIVE["ok"]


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

        with open(conf, "w", encoding="utf-8", newline="\n") as f:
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
                        cert=f"{_CERTS}/ca-cert.pem"))

        r = run_wolfssl("ca", "-config", conf, "-in", csr, "-out", out,
                        "-md", "sha256")
        # wolfCLU's own error exit is -1, i.e. 255 in the low byte. An ASan
        # report exits 1 and a crash exits by signal, so either fails here.
        self.assertEqual(r.returncode & 0xFF, 255,
                         "expected wolfCLU's error exit, got %d" % r.returncode)
        self.assertIn("Unable to open private key file", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(out))

    def test_bad_config_key_replaced_by_keyfile_succeeds(self):
        """An unreadable config private_key does not stop ca when -keyfile
        supplies the key, as openssl ca does."""
        csr = _tmp("tmp_overkey.csr")
        conf = _tmp("tmp_overkey.conf")
        bad = _tmp("tmp_overkey_bad.pem")
        out = _tmp("tmp_overkey_cert.pem")
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.addCleanup(_cleanup, _tmp("index.txt"), csr, conf, bad, out)

        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=overkey",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(bad, "w") as f:
            f.write("not a private key\n")
        with open(conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF.replace(
                f"private_key = {_CERTS}/ca-key.pem",
                f"private_key = {bad}"))

        r = run_wolfssl("ca", "-config", conf, "-keyfile",
                        os.path.join(CERTS_DIR, "ca-key.pem"),
                        "-in", csr, "-out", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.exists(out))

    def test_unreadable_private_key_fails_cleanly(self):
        """A private_key file that is not a key must fail the config load."""
        csr = _tmp("tmp_garbkey.csr")
        conf = _tmp("tmp_garbkey.conf")
        bad = _tmp("tmp_garbkey.pem")
        out = _tmp("tmp_garbkey_cert.pem")
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.addCleanup(_cleanup, _tmp("index.txt"), csr, conf, bad, out)

        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=garbkey",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(bad, "w") as f:
            f.write("not a private key\n")
        with open(conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF.replace(
                f"private_key = {_CERTS}/ca-key.pem",
                f"private_key = {bad}"))

        r = run_wolfssl("ca", "-config", conf, "-in", csr, "-out", out)
        self.assertEqual(r.returncode & 0xFF, 255,
                         "expected wolfCLU's error exit, got %d" % r.returncode)
        self.assertIn("Unable to read private key file", r.stdout + r.stderr)
        self.assertFalse(os.path.exists(out))


class TestCAUnsupportedKey(unittest.TestCase):
    """A CA key wolfCLU does not map to a CA key type must fail, not sign.

    An ed25519 key loads as an EVP_PKEY but is not an RSA, ECDSA or ML-DSA
    key, so signing must refuse it with a clear error and write no cert.
    """

    @classmethod
    def setUpClass(cls):
        if shutil.which("openssl") is None:
            raise unittest.SkipTest("needs openssl to make an ed25519 key")
        cls.ed_key = _tmp("tmp_unsupported_ed25519.pem")
        cls.addClassCleanup(_cleanup, cls.ed_key)
        r = subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519",
                            "-out", cls.ed_key], capture_output=True,
                           text=True)
        if r.returncode != 0:
            raise unittest.SkipTest("openssl cannot make an ed25519 key")

    def setUp(self):
        self.csr = _tmp("tmp_unsupported.csr")
        self.out = _tmp("tmp_unsupported_cert.pem")
        self.conf = _tmp("tmp_unsupported.conf")
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.addCleanup(_cleanup, self.csr, self.out, self.conf,
                        _tmp("index.txt"))
        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=unsupported",
                        "-out", self.csr)
        self.assertEqual(r.returncode, 0, r.stderr)

    def _assert_refused(self, r):
        if "Error reading key from file" in r.stdout + r.stderr:
            # wolfSSL without Ed25519 cannot load the key, so the path under
            # test is never reached on this build
            self.skipTest("this wolfSSL cannot load an ed25519 key")
        self.assertEqual(r.returncode & 0xFF, 255,
                         "expected wolfCLU's error exit, got %d" % r.returncode)
        self.assertIn("Unsupported key type for CA signing",
                      r.stdout + r.stderr)
        self.assertFalse(os.path.exists(self.out),
                         "no certificate may be written on failure")

    def test_unsupported_keyfile_fails(self):
        """ca -keyfile with an ed25519 key is refused."""
        r = run_wolfssl("ca", "-in", self.csr, "-keyfile", self.ed_key,
                        "-cert", os.path.join(CERTS_DIR, "ca-cert.pem"),
                        "-out", self.out, "-days", "30")
        self._assert_refused(r)

    def test_unsupported_keyfile_over_config_key_fails(self):
        """An ed25519 -keyfile replaces the config's RSA private_key and is
        refused, and the stored RSA key is released on the way."""
        with open(self.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF)
        r = run_wolfssl("ca", "-config", self.conf, "-keyfile", self.ed_key,
                        "-in", self.csr, "-out", self.out)
        self._assert_refused(r)


class TestCAMlDsa(unittest.TestCase):
    """ca signing with an ML-DSA CA key.

    The CA keys are checked-in seed-form fixtures. wolfSSL completes them
    itself, so these run on every build that can sign X.509 with ML-DSA.
    """

    CA_KEY = f"{_CERTS}/mldsa/mldsa44-key.pem"

    @classmethod
    def setUpClass(cls):
        _require_mldsa_x509()

    def setUp(self):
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
        with open(conf, "w", encoding="utf-8", newline="\n") as f:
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

    def test_mldsa_ca_default_md_default(self):
        """default_md = default is valid for ML-DSA: it has no separate
        digest, so the setting is ignored rather than rejected."""
        conf = _tmp("tmp_mldsa_mdef.conf")
        out = _tmp("tmp_mldsa_mdef_cert.pem")
        self.addCleanup(_cleanup, conf, out)
        with open(conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF.replace(
                f"certificate = {_CERTS}/ca-cert.pem",
                f"certificate = {self.ca_cert}").replace(
                f"private_key = {_CERTS}/ca-key.pem",
                f"private_key = {self.CA_KEY}").replace(
                "default_md = sha256", "default_md = default"))

        r = run_wolfssl("ca", "-config", conf, "-in", self.csr,
                        "-out", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = run_wolfssl("verify", "-CAfile", self.ca_cert, out)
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


def _splice_public_key(priv_pem, pub_pem, out_pem):
    """Write priv_pem's PKCS#8 with pub_pem's public key embedded in it.

    The result is a valid OneAsymmetricKey whose [1] publicKey belongs to a
    different key from the private key, so it is a mismatched key. Only the
    DER is changed; the private key is taken as-is.
    """
    def pem_der(path):
        with open(path) as f:
            lines = f.read().split("\n")
        return base64.b64decode("".join(
            l for l in lines if l and not l.startswith("-----")))

    def read_tlv(b, o):
        length, hdr = b[o + 1], 2
        if length & 0x80:
            n = length & 0x7f
            length = int.from_bytes(b[o + 2:o + 2 + n], "big")
            hdr = 2 + n
        return b[o], length, o + hdr

    def der_len(n):
        if n < 0x80:
            return bytes([n])
        s = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([0x80 | len(s)]) + s

    priv = pem_der(priv_pem)
    spki = pem_der(pub_pem)
    _, _, o = read_tlv(spki, 0)              # SubjectPublicKeyInfo
    _, l, o = read_tlv(spki, o)              # AlgorithmIdentifier
    _, l, bs = read_tlv(spki, o + l)         # BIT STRING
    pub = spki[bs + 1:bs + l]                # skip the unused-bits byte

    _, l, body = read_tlv(priv, 0)           # OneAsymmetricKey
    body = priv[body:body + l] + b"\x81" + der_len(len(pub) + 1) + b"\x00" + pub
    der = b"\x30" + der_len(len(body)) + body
    b64 = base64.b64encode(der).decode()
    with open(out_pem, "w") as f:
        f.write("-----BEGIN PRIVATE KEY-----\n")
        for i in range(0, len(b64), 64):
            f.write(b64[i:i + 64] + "\n")
        f.write("-----END PRIVATE KEY-----\n")


class TestCAMlDsaMismatchedPublicKey(unittest.TestCase):
    """An ML-DSA key whose embedded public key is for a different key.

    wolfSSL refuses PKCS#8 files that carry an embedded ML-DSA public key,
    so each command must fail on the file: non-zero exit, a wolfCLU error
    exit rather than a crash, and no output written.
    """

    @classmethod
    def setUpClass(cls):
        _require_mldsa_x509()

    def setUp(self):
        base_a = _tmp("tmp_mismatch_a")
        base_b = _tmp("tmp_mismatch_b")
        self.mismatch = _tmp("tmp_mismatch.priv")
        self.csr = _tmp("tmp_mismatch.csr")
        self.conf = _tmp("tmp_mismatch.conf")
        self.out = _tmp("tmp_mismatch_out.pem")
        self.pub = _tmp("tmp_mismatch_out.der")
        self.addCleanup(_cleanup, base_a + ".priv", base_a + ".pub",
                        base_b + ".priv", base_b + ".pub", self.mismatch,
                        self.csr, self.conf, self.out, self.pub)
        for base in (base_a, base_b):
            r = run_wolfssl("genkey", "ml-dsa", "-level", "2", "-out", base,
                            "-output", "keypair", "-outform", "PEM")
            self.assertEqual(r.returncode, 0, r.stderr)
        _splice_public_key(base_a + ".priv", base_b + ".pub", self.mismatch)

        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=mismatch",
                        "-out", self.csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))
        self.addCleanup(_cleanup, _tmp("index.txt"))

    def _assert_clean_refusal(self, r, out):
        self.assertEqual(r.returncode & 0xFF, 255,
                         "expected wolfCLU's error exit, got %d" % r.returncode)
        self.assertFalse(os.path.exists(out), "no output on failure")

    def test_req_refuses(self):
        r = run_wolfssl("req", "-new", "-key", self.mismatch,
                        "-subj", "O=wolfCLU-Test/C=US/CN=mismatch",
                        "-out", self.out)
        self._assert_clean_refusal(r, self.out)

    def test_ca_keyfile_refuses(self):
        r = run_wolfssl("ca", "-in", self.csr, "-keyfile", self.mismatch,
                        "-cert", os.path.join(CERTS_DIR, "ca-cert.pem"),
                        "-out", self.out, "-days", "30")
        self._assert_clean_refusal(r, self.out)

    def test_ca_config_key_refuses(self):
        with open(self.conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF.replace(
                f"private_key = {_CERTS}/ca-key.pem",
                f"private_key = {self.mismatch}"))
        r = run_wolfssl("ca", "-config", self.conf, "-in", self.csr,
                        "-out", self.out)
        self._assert_clean_refusal(r, self.out)

    def test_pkey_pubout_refuses(self):
        """pkey opens -out before it reads the key, so a refused key leaves an
        empty file behind on main too. The check is that no key was written."""
        r = run_wolfssl("pkey", "-in", self.mismatch, "-pubout",
                        "-out", self.pub)
        self.assertEqual(r.returncode & 0xFF, 255,
                         "expected wolfCLU's error exit, got %d" % r.returncode)
        self.assertTrue(not os.path.exists(self.pub) or
                        os.path.getsize(self.pub) == 0,
                        "no public key may be written on failure")


class TestCAMlDsaGenkey(unittest.TestCase):
    """genkey writes ML-DSA private keys without their public key.

    Whether this build can use them depends on the derive API. Where it
    can, req, ca and pkey -pubout must work; where it cannot, req must
    refuse the key and write nothing.
    """

    @classmethod
    def setUpClass(cls):
        _require_mldsa_x509()

    def _genkey(self, base, level):
        self.addCleanup(_cleanup, base + ".priv", base + ".pub")
        r = run_wolfssl("genkey", "ml-dsa", "-level", level, "-out", base,
                        "-output", "keypair", "-outform", "PEM")
        self.assertEqual(r.returncode, 0, r.stderr)
        return base + ".priv"

    def test_genkey_mldsa_ca_sign(self):
        """genkey keys make and use an ML-DSA CA when the public key can be
        derived; otherwise req refuses them and writes nothing."""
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

    def test_genkey_pubout_matches_pub(self):
        """pkey -pubout on a genkey key gives the same DER as its .pub file."""
        if not _mldsa_can_derive():
            self.skipTest("this build cannot derive ML-DSA public keys")
        base = _tmp("tmp_mldsa_pub")
        priv = self._genkey(base, "2")
        derived = base + "_derived.der"
        ref = base + "_ref.der"
        self.addCleanup(_cleanup, derived, ref)

        r = run_wolfssl("pkey", "-in", priv, "-pubout",
                        "-outform", "der", "-out", derived)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_wolfssl("pkey", "-in", base + ".pub", "-pubin", "-pubout",
                        "-outform", "der", "-out", ref)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(derived, "rb") as f, open(ref, "rb") as g:
            self.assertEqual(f.read(), g.read())

    def test_genkey_key_signkey_self_signed(self):
        """x509 -req -signkey with a genkey key signs a self-signed cert."""
        if not _mldsa_can_derive():
            self.skipTest("this build cannot derive ML-DSA public keys")
        key = self._genkey(_tmp("tmp_mldsa_sk"), "2")
        csr = _tmp("tmp_mldsa_sk.csr")
        out = _tmp("tmp_mldsa_sk_cert.pem")
        self.addCleanup(_cleanup, csr, out)

        r = run_wolfssl("req", "-new", "-key", key,
                        "-subj", "O=wolfCLU-Test/C=US/CN=mldsa-signkey",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_wolfssl("x509", "-req", "-in", csr, "-signkey", key,
                        "-days", "1", "-out", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(os.path.exists(out))

    def test_genkey_key_as_config_private_key(self):
        """A genkey key named by private_key in a ca config signs."""
        if not _mldsa_can_derive():
            self.skipTest("this build cannot derive ML-DSA public keys")
        ca_key = self._genkey(_tmp("tmp_mldsa_cfg_ca"), "5")
        ca_cert = _tmp("tmp_mldsa_cfg_ca_cert.pem")
        csr = _tmp("tmp_mldsa_cfg_srv.csr")
        conf = _tmp("tmp_mldsa_cfg.conf")
        out = _tmp("tmp_mldsa_cfg_cert.pem")
        self.addCleanup(_cleanup, ca_cert, csr, conf, out, _tmp("index.txt"))
        _cleanup(_tmp("index.txt"))
        _touch(_tmp("index.txt"))

        r = run_wolfssl("req", "-new", "-x509", "-key", ca_key,
                        "-subj", "O=wolfCLU-Test/C=US/CN=MLDSA-Cfg-CA",
                        "-days", "30", "-out", ca_cert)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_wolfssl("req", "-new",
                        "-key", os.path.join(CERTS_DIR, "server-key.pem"),
                        "-subj", "O=wolfCLU-Test/C=US/CN=mldsa-cfg-server",
                        "-out", csr)
        self.assertEqual(r.returncode, 0, r.stderr)

        with open(conf, "w", encoding="utf-8", newline="\n") as f:
            f.write(CA_CONF.replace(
                f"certificate = {_CERTS}/ca-cert.pem",
                f"certificate = {ca_cert}").replace(
                f"private_key = {_CERTS}/ca-key.pem",
                f"private_key = {ca_key}"))
        r = run_wolfssl("ca", "-config", conf, "-in", csr, "-out", out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = run_wolfssl("verify", "-CAfile", ca_cert, out)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    test_main()
