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
