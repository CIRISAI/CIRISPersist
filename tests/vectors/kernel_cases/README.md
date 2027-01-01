# Kernel's neutral cases, minted by Verify

CANDIDATES, not pinned evidence. Copied 2026-11-29 from CIRISVerify's working
tree (`src/ciris-verify-core/tests/vectors/edition2/kernel_cases/`), minted by
`mint_cases.py`. Form `ciris-verify-minted-cases/1`.

- `seats_minted*.json`: sixteen seat cases from CIRISKernel `vectors-g3`
  4698267 (group membership rows carry `cohort_scope` community; this replaces
  the earlier cf8f955 mint).
- `keyview_minted*.json`: eleven key-view cases from CIRISKernel
  `vectors-keyview` 9dedb78. Case 31's old-key statement lies at its record's
  end: Verify answers it Waiting, and the case relies on that
  (`"outside_record": true`).

Replace with the files of Verify's tag notice, and check their sha256 against
it, before any of this is cited as evidence.

2026-12-01 (persist 62.0.3): `persons_*` and `keyview_*` replaced with the files
of Verify v23.10.0 (51861af), re-minted at kernel-v0.6.2; the persons source is
now `kernel_persons_6f7222d.json` (Kernel 6f7222d, kernel-v0.6.2), its sha256
pinned in `ask_seats::the_expected_answer_files_are_the_pinned_ones`.

2026-12-02 (persist 62.0.3 pre12): every file here re-vendored, byte for byte,
from the RELEASE TAG CIRISVerify v23.11.0 (commit a51f237d0519e4efa76861762a5fda1e31d72d75),
`src/ciris-verify-core/tests/vectors/edition2/kernel_cases/`, which re-minted
every vector with placement at Kernel kernel-v0.6.11 (0b1ba7f). The Kernel
sources are now `kernel_voices_0b1ba7f.json` and `kernel_persons_0b1ba7f.json`
(replacing `kernel_voices_9f53537.json`, `kernel_persons_6f7222d.json`).
`tests/vectors/kernel_expected/` is Kernel kernel-v0.6.12's own tests. The
sha256 pins in `ask_seats`, `present_voices` and `door_admit` moved together
with these bytes.

2026-12-02 (persist 62.0.3, lane k12): every file here re-vendored, byte for byte,
from the RELEASE TAG CIRISVerify v23.12.0 (commit f146f9d0e266edfa2294a509313afbed464834a9),
`src/ciris-verify-core/tests/vectors/edition2/kernel_cases/`, minted at Kernel
kernel-v0.6.12 (f5d2c58). The Kernel sources are now `kernel_voices_f5d2c58.json`
and `kernel_persons_f5d2c58.json` (replacing the `_0b1ba7f` pair);
`seats_minted_pool_2.json` is new. The sha256 pins in `ask_seats`,
`present_voices` and `door_admit` moved together with these bytes.


2026-12-02 (persist 62.0.3): the Kernel pin moved to kernel-v0.6.13 (dbb71a9).
Nothing here was re-vendored: `tests/vectors/kernel_expected/` at that tag is
byte for byte the 0.6.12 files (`audience.json`, `key_person.json`,
`seats.json`), so no sha256 pin moved.

2026-12-16 (persist 63.1.0): the Kernel pin moved to kernel-v0.7.4 (b1e227c2).
`kernel_persons_0_7_4.json` replaces `kernel_persons_69bcd6a.json`: the tag's
`tests/vectors/persons.json`, regenerated under the 0.7.4 rules (a person whose
first key revoked itself keeps its other devices; `keys_device_revoked_all` is
retired: a key's own revocation voids no row of the device list). Its sha256
pin in `ask_seats` moved with it.
`tests/vectors/kernel_expected/` (`seats.json`, `key_person.json`,
`audience.json`) re-vendored from the same tag; the sha256 pins in `ask_seats`
moved with them. The Verify-minted cases (`*_minted*.json`) are not re-minted:
where a minted question still carries a pre-0.7.4 answer, the tests name it.

2026-12-17 (persist 63.1.0): the Kernel pin moved to kernel-v0.7.7 (907b9f90).
`tests/vectors/kernel_expected/key_person.json` re-vendored from that tag (the
Kernel regenerated it in 0.7.7); its sha256 pin in `ask_seats` moved with it.
`seats.json`, `audience.json` and `kernel_persons_0_7_4.json` are byte for
byte the 0.7.7 files and did not move.

2026-12-18 (persist 63.1.0): the Kernel pin moved to kernel-v0.7.9 (7a732b79)
and Verify to v25.0.0 (3bc350f9). `tests/vectors/kernel_expected/key_person.json`
re-vendored from the Kernel tag; its sha256 pin in `ask_seats` moved with it.
`seats.json`, `audience.json` and `kernel_persons_0_7_4.json` are byte for
byte the 0.7.9 files and did not move.

2026-12-18 (persist 63.2.0): the Kernel pin moved to kernel-v0.7.13 (fd212c5f).
Nothing here moved: at that tag `key_person.json` is byte for byte the
vendored file, and `seats.json` and `audience.json` differ from the vendored
ones only in the line that stamps their source (every case is the same).

Then to kernel-v0.7.14 (d9463bd3): nothing here moved. The one fixture the
Kernel changed between the two tags is its own `seat.json`, not vendored here.

2026-12-19 (persist 63.3.0): the Kernel pin moved to kernel-v0.7.16
(65262c6d). `key_person.json` is re-vendored from that tag, and its sha256
pin in `ask_seats` moved with it. `seats.json` and `audience.json` differ
from the tag's only in the lines that stamp their source.

`persons_074_minted.json`, `persons_074_minted_pool_0.json` and
`persons_074_expected.txt` are Verify's mint of kernel-v0.7.4's persons cases
(CIRISVerify fc5ed507, branch kernel-persons-0.7.4, on top of v24.1.3:
17 cases, `keys_device_revoked_all` retired). They replace `persons_minted.json`
in every replay; the older mint stays in the tree unreplayed.

2026-12-19 (persist 63.3.0): the Kernel pin moved to kernel-v0.8.1 (df9998e7).
`kernel_persons_0_8_1.json` (the tag's `tests/vectors/persons.json`, 28 cases)
replaces `kernel_persons_0_7_4.json`, and `key_person.json` is re-vendored from
the tag; their sha256 pins in `ask_seats` moved with them. Every founding
record of a key, its first or a renewal, is that key's genesis head; a key's
type is what any held record of it says. `seats.json` and `audience.json`
differ from the tag's only in the lines that stamp their source. The
Verify-minted `persons_074_*` cases are not re-minted.

2026-12-20 (persist 63.3.0): `persons_081_minted.json`,
`persons_081_minted_pool_0.json`, `persons_081_minted_pool_1.json` and
`persons_081_expected.txt` are Verify's mint of kernel-v0.8.1's persons cases
(CIRISVerify main at 1aebd746, PR #398, byte-identical at tag v25.1.0,
bfe907d6; 28 cases, two pool files). They
replace `persons_074_*` in every replay; the older mints stay in the tree
unreplayed. In `persons.two_persons_two_records` and
`persons.two_persons_key_kept`, k2 is added to two persons' lists, and its own
record (`rec.k2/k2`) waits, as Verify's expected file says.

2026-12-28 (persist 63.9.0): the Kernel pin moved to kernel-v0.16.2. `seats.json`,
`key_person.json` and `audience.json` are re-vendored from the tag, and the sha256 pins of
the first two in `ask_seats` moved with them. The persons cases stay those of 0.8.1.

2026-12-30 (persist 63.10.0): the Kernel pin moved to kernel-v0.17.0. `seats.json`,
`key_person.json` and `audience.json` are the tag's as they are here, byte for byte.

2026-12-31 (persist 63.11.0): the Kernel pin moved to kernel-v0.18.0. `key_person.json` is
re-vendored from the tag; `seats.json` and `audience.json` have not changed. All three are the
tag's, byte for byte.
