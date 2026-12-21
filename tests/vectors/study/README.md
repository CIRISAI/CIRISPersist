# Study records

Real records in `ciris/study/0`, checked by `tests/study_records.rs`
against Persist's vendored schema (`src/schema/study_0.schema.json`).

- Nineteen files from CIRISStudy `format/examples` at 77074cff, unchanged.
- `paper.clean.test.comp_c_6.blind_readers_apart.json`: one owed-test record
  from CIRISHolon `study/forward/paper.clean/records` at c1ad142, unchanged.
  It writes the owed test's fields in `when`, as records did before the
  CIRISHolon#513 additions.

On 2026-12-20 the same check took all 14,801 records of CIRISStudy
`format/examples` and `fields` (77074cff) and CIRISHolon `study/forward`
(c1ad142).
