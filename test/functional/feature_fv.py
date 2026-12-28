#!/usr/bin/env python3
# Copyright (c) 2026 The Emercoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""File Validator (FV) protocol on top of NVS: fv:sha256=<hash> and val:<validator>.

Checks the rules every FV client (fv.php, the GUI window) relies on, using only RPC:

- A signature covers "validator|score|fv:sha256=<hash>" and is made by the current
  address of val:<validator>, P2WPKH or P2PKH.
- It does not carry over to another file, score or validator.
- name_update of val: without toaddress (or with "legacy") moves it to a new key and so
  revokes every earlier signature; passing the current address keeps them; moving the
  name back restores them.
- A deleted or expired val: name validates nothing. Whoever registers it again owns the
  identity, but does not inherit the old signatures.
- fv: names are first come, first served: a stranger can occupy a file's record, but
  cannot make it carry a valid signature.
- The chain does not enforce the [a-z.-] validator charset. Clients have to.
"""

import hashlib
import re

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error

BLOCKS_PER_DAY = 175
VALIDATOR = 'privatenessnetwork'

PASSED = 'PASSED'
FAILED = 'FAILED'            # not signed by the validator's current address
INACTIVE = 'INACTIVE'        # val: name missing, deleted or expired
BAD_NAME = 'BAD_NAME'        # validator name outside [a-z.-]
MALFORMED = 'MALFORMED'      # not validator|score|signature
UNSUPPORTED = 'UNSUPPORTED'  # val: name on an address that has no single key


def fv_name(data):
    return 'fv:sha256=' + hashlib.sha256(data).hexdigest()


class FileValidatorTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, blocks=1):
        self.sync_all()
        self.nodes[0].generate(blocks)
        self.sync_all()

    def sig_line(self, node, data, validator=VALIDATOR, score='100'):
        """What a validator hands to the publisher."""
        address = node.name_show('val:' + validator)['address']
        sig = node.signmessage(address, '|'.join([validator, score, fv_name(data)]))
        return 'SIG=' + '|'.join([validator, score, sig])

    def check_line(self, line, name):
        """One SIG= line, checked from the node that holds none of the validator's keys."""
        user = self.nodes[1]
        parts = line[len('SIG='):].split('|')
        if len(parts) != 3:
            return MALFORMED
        validator, score, sig = parts
        if not re.fullmatch('[a-z.-]+', validator):
            return BAD_NAME
        try:
            val = user.name_show('val:' + validator)
        except Exception:
            return INACTIVE
        if val.get('deleted') or val.get('expired'):
            return INACTIVE
        if user.validateaddress(val['address'])['isscript']:
            return UNSUPPORTED
        try:
            ok = user.verifymessage(val['address'], sig, '|'.join([validator, score, name]))
        except Exception:
            return MALFORMED
        return PASSED if ok else FAILED

    def check_file(self, data):
        """The verdict for each SIG= line of the file's record; None without a record."""
        name = fv_name(data)
        try:
            rec = self.nodes[1].name_show(name)
        except Exception:
            return None
        if rec.get('deleted') or rec.get('expired'):
            return None
        return [self.check_line(line, name) for line in rec['value'].split('\n') if line.startswith('SIG=')]

    def run_test(self):
        validator, other = self.nodes
        validator.generate(110)
        self.sync_all()
        for _ in range(10):
            validator.sendtoaddress(other.getnewaddress(), 10)
        self.mine()

        val = 'val:' + VALIDATOR
        release = b'release 1.0'

        self.log.info("Register the validator, publish and check a signed file")
        validator.name_new(val, 'Privateness Network', 100)
        self.mine()
        address = validator.name_show(val)['address']
        good = self.sig_line(validator, release)
        validator.name_new(fv_name(release), 'File: release-1.0\n' + good, 100)
        self.mine()
        assert_equal(self.check_file(release), [PASSED])
        assert_equal(self.check_file(release + b'\0'), None)

        self.log.info("A signature is bound to the file, the score and the validator")
        assert_equal(self.check_line(good, fv_name(b'malware')), FAILED)
        assert_equal(self.check_line(good.replace('|100|', '|99|'), fv_name(release)), FAILED)
        other.name_new('val:mallory', 'x', 100)
        self.mine()
        assert_equal(self.check_line(good.replace(VALIDATOR, 'mallory'), fv_name(release)), FAILED)

        self.log.info("Bad lines do not hide a good one")
        validator.name_update(fv_name(release), '\n'.join([
            'SIG=nosuchvalidator|100|AAAA', 'SIG=' + VALIDATOR + '|100', 'SIG=' + VALIDATOR + '|100|***', good]), 1)
        self.mine()
        assert_equal(self.check_file(release), [INACTIVE, MALFORMED, MALFORMED, PASSED])

        self.log.info("Renewing val: with its current address keeps the signatures")
        validator.name_update(val, 'Privateness Network', 1, address)
        self.mine()
        assert_equal(validator.name_show(val)['address'], address)
        assert_equal(self.check_line(good, fv_name(release)), PASSED)

        self.log.info("Renewing val: without an address, or with \"legacy\", revokes them")
        for toaddress in [[], [''], ['legacy']]:
            validator.name_update(val, 'Privateness Network', 1, *toaddress)
            self.mine()
            assert validator.name_show(val)['address'] != address
            assert_equal(self.check_line(good, fv_name(release)), FAILED)
        self.log.info("A P2PKH validator can sign too")
        assert_equal(self.check_line(self.sig_line(validator, release), fv_name(release)), PASSED)
        self.log.info("Moving val: back to the signing address restores them")
        validator.name_update(val, 'Privateness Network', 1, address)
        self.mine()
        assert_equal(self.check_line(good, fv_name(release)), PASSED)

        self.log.info("val: on a script address cannot sign or validate")
        key = validator.getaddressinfo(validator.getnewaddress())['pubkey']
        script_address = validator.addmultisigaddress(1, [key], '', 'legacy')['address']
        validator.name_new('val:multisig', 'x', 100, script_address)
        self.mine()
        assert_raises_rpc_error(-3, "Address does not refer to key",
                                validator.signmessage, script_address, 'x')
        assert_equal(self.check_line('SIG=multisig|100|AAAA', fv_name(release)), UNSUPPORTED)

        self.log.info("A stranger can occupy a file's record, not forge its signature")
        unreleased = b'release 2.0'
        other.name_new(fv_name(unreleased), 'File: release-2.0\n' + good, 100)
        self.mine()
        assert_equal(self.check_file(unreleased), [FAILED])
        assert_raises_rpc_error(None, "name_new on an unexpired name",
                                validator.name_new, fv_name(unreleased), 'x', 100)
        assert_raises_rpc_error(None, "not yours",
                                validator.name_update, fv_name(unreleased), 'x', 100)

        self.log.info("The chain accepts look-alike validators, clients must not")
        for fake in ['privatenessnetw0rk', 'Privatenessnetwork', 'privatenessnetwork ']:
            other.name_new('val:' + fake, 'Privateness Network', 100)
            self.mine()
            assert_equal(self.check_line(self.sig_line(other, release, fake), fv_name(release)), BAD_NAME)

        self.log.info("A deleted val: validates nothing; its next owner starts from zero")
        validator.name_delete(val)
        self.mine()
        assert_equal(self.check_line(good, fv_name(release)), INACTIVE)
        other.name_new(val, 'hijacked', 1)
        self.mine()
        assert_equal(self.check_line(good, fv_name(release)), FAILED)
        assert_equal(self.check_line(self.sig_line(other, b'malware'), fv_name(b'malware')), PASSED)

        self.log.info("An expired val: validates nothing")
        hijacked = self.sig_line(other, release)
        self.mine(BLOCKS_PER_DAY + 1)
        assert_equal(other.name_show(val)['expired'], True)
        assert_equal(self.check_line(hijacked, fv_name(release)), INACTIVE)


if __name__ == '__main__':
    FileValidatorTest().main()
