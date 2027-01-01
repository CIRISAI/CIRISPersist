#!/usr/bin/env python3
"""Takes the damage out of the tests of the part "keys and fold" that cut, damage or refuse, one kind at a time: each has to fail without its own damage.

    damage_off.py        changes the tests and `for_tests.rs` in this checkout. NEVER COMMIT WHAT IT CHANGES; `git checkout src tests` takes it back.

Then run the tests once for each kind, with OFF=KIND in the environment, and once without OFF, where all have to pass:

    cut     no cut: every disk is the one at the end           lost    nobody says that facts were lost
    tear    every disk is whole at its cut                     rm      no index, log or copy is removed, nothing is torn off
    again   no cut of the opening of a cut disk                old     no copy of the halts' record is an old one
    bit     no wrong bit                                       full    the disk is not full
    err     the disk gives no error                            sync    no sync fails
    fails   no function is told to fail

What each run gave is in CUTS.md, "The floors". It stops if a line that it changes is not there exactly once.
"""


def ed(path, changes):
    text = open(path).read()
    for old, new in changes:
        assert text.count(old) == 1, (path, text.count(old), old)
        text = text.replace(old, new)
    open(path, "w").write(text)


o='std::env::var("OFF").as_deref() %s Ok("%s")'
on=lambda n:o%('!=',n); off=lambda n:o%('==',n)
ed('tests/common/door_cuts.rs',[
("let disk = replay.disk(variant, &mut Rng(variant << 32 | operation as u64));",
 "let variant = if "+off('tear')+" { 1 } else { variant };\nlet disk = if "+off('cut')+" { record.disk(record.len(), 1, &mut Rng(1)) } else { replay.disk(variant, &mut Rng(variant << 32 | operation as u64)) };")])
ed('src/store/ceg/cuts.rs',[
("                        let disk = replay.disk(variant, &mut rng);",
 "let of_disk = if "+off('tear')+" { 1 } else { variant };\nlet disk = if "+off('cut')+" { model.record.disk(model.record.len(), 1, &mut rng) } else { replay.disk(of_disk, &mut rng) };"),
("                let cut = usize","let disk = if "+off('again')+" { opened.disk(opened.len(), 1, &mut Rng(1)) } else { disk };\n                let cut = usize"),
])
ed('tests/ceg_last_cuts.rs',[
("                let disk = record.disk(operation, variant, &mut rng);\n                cuts","                let disk = if "+off('cut')+" { record.disk(record.len(), 1, &mut rng) } else { record.disk(operation, if "+off('tear')+" { 1 } else { variant }, &mut rng) };\n                cuts"),
("        assert!(files.damage(\"own-00000001\", at as u64, 3));","        if "+on('bit')+" { assert!(files.damage(\"own-00000001\", at as u64, 3)); }"),
])
ed('src/store/ceg/for_tests.rs',[
("    let space = space(space_name).expect(\"a space\");\n    super::watched","    let space = space(space_name).expect(\"a space\");\n    let times = if "+off('err')+" { 0 } else { times };\n    super::watched"),
('        self.failing().insert(function.to_owned());','        if '+on('fails')+' { self.failing().insert(function.to_owned()); }'),
("    super::lost::say(folder)","    if "+off('lost')+" { return Ok(()); }\n    super::lost::say(folder)"),
("        let (id, folder) = (*statement_id, self.folder().to_owned());\n        self.0\n            .store(\"for_tests\", move |store| {\n                let failed = |what: &str| Error::Backend(format!(\"ceg: damage",
 "        if "+off('bit')+" { return Ok(()); }\n        let (id, folder) = (*statement_id, self.folder().to_owned());\n        self.0\n            .store(\"for_tests\", move |store| {\n                let failed = |what: &str| Error::Backend(format!(\"ceg: damage"),
])
ed('tests/ceg_halt_arrives.rs',[
("        write(file, *at, byte ^ 1);","        if "+on('bit')+" { write(file, *at, byte ^ 1); }"),
("            file.set_len((end - bytes) as u64).unwrap();","            if "+on('rm')+" { file.set_len((end - bytes) as u64).unwrap(); }"),
("                t.delete_fact(\"HALTS\", &key).await.unwrap();","                if "+on('rm')+" { t.delete_fact(\"HALTS\", &key).await.unwrap(); }"),
("        tests.put_fact(\"HALTS\", &old, &before).await.unwrap();","        if "+on('old')+" { tests.put_fact(\"HALTS\", &old, &before).await.unwrap(); }"),
])
ed('tests/ceg_keys.rs',[
("                bytes[at] ^= 1;\n                std::fs::write(&path, &bytes).unwrap();","                bytes[at] ^= 1;\n                if "+on('bit')+" { std::fs::write(&path, &bytes).unwrap(); }"),
])
import re
p='tests/ceg_lost_start.rs';s=open(p).read()
s,n=re.subn(r'( +)(std::fs::remove_file\([^;]*\)\.unwrap\(\);)',lambda m:m[1]+"if "+on('rm')+" { "+m[2]+" }",s);print(n)
def r(a,b):
    global s
    assert s.count(a)==1,a; s=s.replace(a,b)
r("                    std::fs::write(file.path(), vec![7; len]).unwrap();","                    if "+on('bit')+" { std::fs::write(file.path(), vec![7; len]).unwrap(); }")
r('            disk.0.insert("facts-lost".into(), Arc::new(vec![]));','            if '+on('lost')+' { disk.0.insert("facts-lost".into(), Arc::new(vec![])); }')
r("            bytes[at..].iter_mut().for_each(|b| *b ^= 0x55);","            if "+on('bit')+" { bytes[at..].iter_mut().for_each(|b| *b ^= 0x55); }")
r('            disk.0.remove("index");','            if '+on('rm')+' { disk.0.remove("index"); }')
r("        files.set_free(Some(0));","        if "+on('full')+" { files.set_free(Some(0)); }")
r("        files.fail_at(files.operations() + at, Fault::Sync);","        if "+on('sync')+" { files.fail_at(files.operations() + at, Fault::Sync); }")
open(p,'w').write(s)
