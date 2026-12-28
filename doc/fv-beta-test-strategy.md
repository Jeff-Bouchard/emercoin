# File Validator (FV) beta-test strategy: `val:privatenessnetwork`

**Goal:** decide whether the new File Validator window can be trusted to tell a user
"this file is authentic", and bring `val:privatenessnetwork` into service as a validator
without ever putting its identity at risk.

**Three rules to know before touching mainnet**

1. **Always renew `val:` with its current address.** `name_update` without an address moves
   the name to a fresh key, which revokes every signature you have ever made.
2. **Never let `val:` expire.** Anyone can then register it and sign as you.
3. **Register `fv:` before publishing the file.** Names are first come, first served. Someone
   who has your file can occupy its record, and you cannot evict them.

## 1. What is under test

| Piece | What it is | Source |
|---|---|---|
| Protocol | `fv:sha256=<hash>` records carrying `SIG=validator\|score\|signature` lines | [FV documentation][doc] |
| GUI | File Validator window in Manage Names | [emercoin PR 128][pr], merged to `develop` on 2026-12-21 |
| Reference | `fv.php` | [emercoin/FV][fv] |
| Identity | `val:privatenessnetwork`; the name satisfies the `[a-z.-]` rule | this document |

How a check works: hash the file, read `fv:sha256=<hash>`, then for each `SIG=` line verify the
signature over `validator|score|fv:sha256=<hash>` against the **current** address of
`val:<validator>`.

### What is known, and how

| Status | Claim |
|---|---|
| **Proven on regtest** at `69273be` (0.8.8) | Every protocol rule in section 3, by `test/functional/feature_fv.py` |
| **Reported by the PR, not checked here** | GUI behaviour: "revoked" state for former addresses, trust list in `fv-trusted.txt` in the data directory, nothing sent to the network, confirmation before an address-less `val:` update. The author tested on regtest with an offscreen GUI and did not build the full test suite |
| **Unknown** | GUI source (this fork does not contain PR 128), the format of `fv-trusted.txt`, the mainnet state of `val:privatenessnetwork`, whether testnet is currently usable |

## 2. Threat model

| # | Threat | Defence | Tested in |
|---|---|---|---|
| T1 | Tampered file | Different hash, so no record | P1, G2 |
| T2 | Valid signature copied to another file, score or validator | All three are in the signed text | P2, G3 |
| T3 | Look-alike validator (`privatenessnetw0rk`) | **Client only.** The chain accepts any name | P8, G4 |
| T4 | Unknown validator with a perfectly valid signature | User's trust list | G5 |
| T5 | Validator key or name lost, sold, expired | Check current address and expiry | P4, P9, P10, G6 |
| T6 | Record occupied by a stranger | Register first; signatures still cannot be forged | P7, G7 |
| T7 | Hostile text in the record (HTML, fake "PASSED", links) | GUI must render as plain text | G8 |
| T8 | Node behind the tip or on a wrong fork | GUI must refuse or warn | G9 |
| T9 | Old, vulnerable but genuine release | **Not covered by FV.** It proves origin, not freshness | Document it |
| T10 | One bad file signed by mistake | **No per-file revocation** by the validator; moving `val:` revokes everything | Raise upstream |

## 3. Protocol tests (automated, done)

    test/functional/feature_fv.py

It takes about a minute and passes on 0.8.8. Re-run it on every nightly.

| # | Case | Result |
|---|---|---|
| P1 | Signed file; same file with one byte added | PASSED; no record |
| P2 | Signature reused for another file, score or validator | FAILED |
| P3 | Unknown validator, missing field and bad base64 next to a good line | Good line still PASSED |
| P4 | Renew `val:` with its current address | Signatures kept |
| P5 | Renew `val:` with no address, `""` or `legacy` | **All signatures revoked**; moving the name back restores them |
| P6 | `val:` on bech32 / legacy / multisig address | Works / works / **cannot sign** |
| P7 | Stranger registers `fv:` first | Publisher locked out; the stranger's signature line FAILED |
| P8 | `privatenessnetw0rk`, capital letter, trailing space | Chain accepts them; the client must reject |
| P9 | `val:` deleted, then registered by someone else | Old signatures FAILED; **new owner's signatures PASSED** |
| P10 | `val:` expired | INACTIVE |

P6 has a consequence: the validator identity cannot be protected by multisig. Protect the one
key by keeping its wallet offline or encrypted, and backed up.

## 4. GUI tests (manual, your main contribution)

Run on Linux and Windows, first on regtest. "Must" is the pass criterion. For each case compare
three verdicts: **GUI, `fv.php`, and the RPC commands in section 6**. Any disagreement is a bug.

| # | Do | Must |
|---|---|---|
| G1 | Check a correctly signed file | Show the validator, its description and a valid result |
| G2 | Flip one byte; rename the file without changing it | No record; unchanged result |
| G3 | Record with a signature copied from another file | Show it as invalid |
| G4 | Validators with a digit, a capital, a trailing space, a Cyrillic `а` | Reject the name, not merely fail the signature |
| G5 | Valid signature from a validator absent from `fv-trusted.txt`; then add it; then break the file (empty, CRLF, comments, duplicates, unreadable) | Never look the same as a trusted one; never fail open |
| G6 | `val:` moved, expired, deleted, re-registered by another wallet | Four cases, none shown as valid for old signatures; revoked distinguishable from forged |
| G7 | Record occupied by a stranger, no valid signature | Never suggest the file is authentic because a record exists |
| G8 | Record value with `<b>PASSED</b>`, `<img src=http://...>`, control and right-to-left characters, 20 KB of `SIG=` lines, the same validator repeated | Plain text, no network request, no freeze, one validator counted once |
| G9 | Check during initial download, offline, and with a stale tip | Refuse or warn clearly |
| G10 | Files: 0 bytes, over 4 GB, Unicode path, network drive, no read permission, changed while hashing | Correct hash or clear error; window stays responsive; can cancel |
| G11 | Sign with the wallet locked, unlocked for minting only, without the `val:` key, with `val:` on multisig | Clear error; no partial `SIG=` line |
| G12 | Sign, then watch the mempool | Nothing sent until you confirm in Manage Names |
| G13 | Add your signature to a record that already has others | Existing text and signatures preserved exactly |
| G14 | Update `val:` in Manage Names with an empty address, `legacy`, a different address, and the current one | Warn for the first three. **Also try the console and a multi-name update**, where a warning may be missing |
| G15 | Compare the "created" date after the `fv:` record has been updated | Show first registration. `name_show` returns the time of the **last update**, so a client using it is wrong; `name_history` has the original |
| G16 | Existing `dpo:` and notary records, since those windows were removed | Still visible and updatable in Manage Names |

## 5. Rollout and gates

| Phase | Where | Work | Go on only if |
|---|---|---|---|
| 0. Prepare | Isolated machine or VM | Verify the nightly download, back up `wallet.dat`, use a separate `-datadir` | Backup restored successfully once |
| 1. Regtest | Local, free | `feature_fv.py`, then G1-G16 | No false "valid" of any kind |
| 2. Testnet | If it has peers and blocks | G1, G6, G12-G15 with real propagation; two machines | GUI, `fv.php` and RPC agree |
| 3. Mainnet read-only | Your real node | Check the documented `emercoin` and `olegarch` example; audit `val:privatenessnetwork` | Audit in section 6 is clean |
| 4. Mainnet canary | One harmless file | Register, sign, publish; verify from a second machine that lacks your keys | A person outside the team gets the right verdict |
| 5. Service | Real releases | Sign each release; renew and audit on a calendar | Continuous |

**Stop at once and report privately** if anything produces a false "valid", spends or moves a
name without confirmation, or exposes a key. Those are release blockers; do not post them in a
public issue first. Agree a private channel with the Emercoin maintainers in phase 0:
`SECURITY.md` in this repository still gives Bitcoin Core's address.

Do not run a beta build against the only copy of the wallet that holds `val:privatenessnetwork`.

## 6. Operator runbook for `val:privatenessnetwork`

Needs `jq`. Set `CLI="emercoin-cli -regtest"` to rehearse; every command below was run that way.

**Audit** (read-only). Compare the address with your own records, and `ismine` must be true.

```bash
CLI="emercoin-cli"; VAL=privatenessnetwork
$CLI name_show "val:$VAL"
ADDR=$($CLI name_show "val:$VAL" | jq -r .address)
$CLI getaddressinfo "$ADDR" | jq '{address, ismine, isscript}'
```

**Register**, only if the audit shows the name does not exist, is deleted or has expired. The
rental fee is small, so choose a long term (here 10 years) and still renew early.

```bash
$CLI name_new "val:$VAL" "Privateness Network file validator" 3650
```

**Renew safely.** This keeps the value and the address, and adds a year to the current expiry.

```bash
VALUE=$($CLI name_show "val:$VAL" | jq -r .value)
$CLI name_update "val:$VAL" "$VALUE" 365 "$ADDR"
```

**Sign and publish a release**, before the file is public.

```bash
FILE=release.bin
KEY="fv:sha256=$(sha256sum < "$FILE" | cut -d' ' -f1)"
SIG=$($CLI signmessage "$ADDR" "$VAL|100|$KEY")
$CLI name_new "$KEY" "File: $(basename "$FILE")
SIG=$VAL|100|$SIG" 3650
```

**Verify independently**, on a machine without your keys, after the record is mined.

```bash
FILE=release.bin; VAL=privatenessnetwork
KEY="fv:sha256=$(sha256sum < "$FILE" | cut -d' ' -f1)"
$CLI name_show "$KEY" | jq -r .value
SIG=$($CLI name_show "$KEY" | jq -r .value | grep "^SIG=$VAL|100|" | cut -d'|' -f3)
$CLI name_show "val:$VAL" | jq '{address, expired, deleted}'
$CLI verifymessage "$($CLI name_show "val:$VAL" | jq -r .address)" "$SIG" "$VAL|100|$KEY"
```

`true` counts only if `expired` and `deleted` are both `null`.

**Using nvs.ness.cx.** Its form has an optional address field. For `val:` always fill it with an
address from your own wallet; otherwise you may not hold the key, and only the key's holder can
sign. For `fv:` records any holder works, because trust comes from the signature, but only the
holder can update the record.

**If something goes wrong**

| Event | Action |
|---|---|
| Accidental address change | `name_update` back to the old address restores all signatures, if you still hold both keys |
| Key compromised | Move `val:` to a new address immediately: this revokes everything. A thief with the key can move the name too, so be first. Then re-sign good files |
| `val:` close to expiry | Renew with `"$ADDR"` now |
| `fv:` record occupied | Rebuild so the hash changes, register, then publish |

## 7. Reporting

One issue per defect, with: build version and download hash, OS, network, block height, case
number, exact record name and value, the GUI / `fv.php` / RPC verdicts, expected result, and a
screenshot.

| Severity | Meaning |
|---|---|
| S1 blocker | False "valid", lost or moved name, unconfirmed send, key exposure |
| S2 major | False "invalid", crash, trust state unclear, warning missing |
| S3 minor | Wording, layout, slow but correct |

Worth proposing upstream already:

1. Add `feature_fv.py`, so the protocol rules stay covered.
2. Per-file revocation, for example a signed `REVOKE` line in the validator's own namespace (T10).
3. An address-change warning for `val:` in RPC, not only in the GUI (P5).
4. State in the documentation that FV does not prove a file is the latest version (T9).

**Exit criteria:** G1-G16 pass on Linux and Windows, no open S1 or S2, all three verdicts agree in
every case, and the mainnet canary is verified by someone outside the team.

[doc]: https://emercoin.com/en/documentation/blockchain-services/fv/
[pr]: https://github.com/emercoin/emercoin/pull/128
[fv]: https://github.com/emercoin/FV
