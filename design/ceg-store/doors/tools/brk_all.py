import sys
p=sys.argv[1]+'/src/engine/piece_doors.rs'; s=open(p).read(); bad=[]
def r(a,b,n=1):
    global s
    if s.count(a)!=n: bad.append((s.count(a),a)); return
    s=s.replace(a,b)
r("/// The bytes of one receiver, in order, hashed",'fn brk(n: &str) -> bool { std::env::var("BRK").is_ok_and(|v| v == n) }\n/// The bytes of one receiver, in order, hashed')
# the receiver
r("        if self.too_many || next.len() as u64 > self.missing() {",'''        let next = if brk("take_what_fits") { &next[..next.len().min(self.missing() as usize)] } else { next };
        if self.too_many || next.len() as u64 > self.missing() {
            if brk("no_poison") { return Ok(Wrote::TooMany); }''')
r("        self.bytes.extend_from_slice(next);",'if brk("order") { self.bytes.splice(0..0, next.iter().copied()); } else { self.bytes.extend_from_slice(next); }')
r("self.missing() == 0;",'(self.missing() == 0 || brk("short_ok"));')
r("self.hash.finalize().as_slice() == id",'(self.hash.finalize().as_slice() == id || brk("no_hash"))')
r("        Ok(self.got.write(next)?)",'''let w = self.got.write(next)?;
        if brk("keep_early") && self.got.missing() == 0 { let _ = self.engine.put_file_bytes(&self.row, &self.got.bytes).await; let _ = self.engine.put_file_chunk(&self.row, 0, &self.got.bytes).await; }
        Ok(w)''')
r("        match self {\n            Self::File(o)",'        if brk("held_any") { if let Self::Chunk(at) = self { return at.iter().any(|(_, o)| matches!(o, ChunkOutcome::Stored(_) | ChunkOutcome::AlreadyHeld(_))); } }\n        match self {\n            Self::File(o)')
# finish
r("            Place::Chunk(_, at) => at,\n",'            Place::Chunk(_, at) => { if brk("list_again") { let _ = engine.file_chunks(&row, 0, usize::MAX).await?; } at }\n')
r("            let o = match engine.put_file_chunk(",'            if brk("first_only") && !out.is_empty() { break; }\n            let o = match engine.put_file_chunk(')
r("            if out.is_empty() {\n",'            if out.is_empty() && !brk("late_answers") {\n')
r("ChunkOutcome::Withdrawn => Some(NotKept::Withdrawn),",'ChunkOutcome::Withdrawn if !brk("late_withdrawn") => Some(NotKept::Withdrawn),')
r("ChunkOutcome::NoManifest => Some(NotKept::NoManifest),",'ChunkOutcome::NoManifest if !brk("late_no_manifest") => Some(NotKept::NoManifest),')
# begin
r("                Some(b) if b.len() as u64 != declared => {",'                Some(b) if b.len() as u64 != declared && !brk("here_length") => {')
r("                Some(b) => match self.put_file_bytes(row, &b).await {",'                Some(_) if brk("here_unrecorded") => Some(Received::File(PutOutcome::AlreadyHeld(*id))),\n                Some(b) => match self.put_file_bytes(row, &b).await {')
r("if here.is_some() && self.is_down(row).await? {",'if (here.is_some() || brk("down_always_asked")) && !brk("down_here") && self.is_down(row).await? {')
r("        if let Some(verdict) = here {",'        let here = if brk("never_here") { None } else { here };\n        if let Some(verdict) = here {')
r("        if declared > cap as u64 {",'        if !brk("no_cap") && (declared > cap as u64 || (brk("cap_off") && declared == cap as u64)) {')
r("takedown::token::TOMBSTONED =>",'takedown::token::TOMBSTONED if !brk("error_down") =>')
r('"row_withdrawn" =>','"row_withdrawn" if !brk("error_withdrawn") =>')
r("        if at_write\n",'        if at_write && !brk("error_at_write")\n')
r("                .is_some()\n        {\n            return Ok(NotKept::TakenDown);",'                .is_some() == !brk("swap_at_write")\n        {\n            return Ok(NotKept::TakenDown);')
r("            for seq in at {",'            for seq in at {\n if brk("here_elsewhere") { continue; }\n if brk("here_first") && *seq != at[at.len() - 1] { continue; }')
r("            FileAddress::Digest(d) if d == *id =>",'            FileAddress::Digest(d) if d == *id || brk("file_not_named") =>')
r("        if sid.strip_prefix",'        if !brk("address") && sid.strip_prefix')
r("        if on_backend!(self, b => blobs::withdrawn(b, row).await?) {",'        if !brk("withdrawn") && on_backend!(self, b => blobs::withdrawn(b, row).await?) {')
r("            return Ok(Err(if self.is_down(row).await? {",'            if brk("gather") { return Ok(Ok(Place::File)); }\n            return Ok(Err(if !brk("down_no_manifest") && self.is_down(row).await? {')
r("at.retain(|c| c.sha256 == *id);",'if !brk("not_named") { at.retain(|c| c.sha256 == *id); }')
r("} else if at.iter().all(|c| u64::from(c.stored_len) != declared) {",'} else if !brk("length") && if brk("length_any") { at.iter().any(|c| u64::from(c.stored_len) != declared) } else { at.iter().all(|c| u64::from(c.stored_len) != declared) } {')
# serve and the small doors
r("            if !inline {",'            if !inline && !brk("kind") {')
r("from.saturating_add(len - 1);",'from.saturating_add(len - 1).saturating_add(u64::from(brk("range_off")));')
r("            let Some(head) = b.blob_head(id).await? else {",'''            if brk("empty_first") && len == 0 { return Ok(Some(BlobPart { bytes: Vec::new(), blob_len: 0 })); }
            let Some(head) = b.blob_head(id).await? else {''')
r("if len == 0 || from >= blob_len {",'if len == 0 || (from >= blob_len && !brk("beyond")) {')
r("on_backend!(self, b => b.inline_bytes_cap())",'if brk("capdoor") { return 1024 * 1024; } on_backend!(self, b => b.inline_bytes_cap())')
r("on_backend!(self, b => blobs::get(b, id).await)",'if brk("blobdoor") { return self.file_bytes(id).await.map(|x| x.or(Some(vec![]))); } on_backend!(self, b => blobs::get(b, id).await)')
r("on_backend!(self, b => blobs::has(b, ids).await)",'on_backend!(self, b => blobs::has(b, ids).await).map(|mut v| { if brk("hasdoor") { v.reverse(); } v })')
r("on_backend!(self, b => blobs::cut_if_withdrawn(b, row, node).await)",'if brk("cutscope") { let n = node.to_owned(); return Box::pin(crate::ask::own_copy::with_device_keys(Some(Default::default()), async move { on_backend!(self, b => blobs::cut_if_withdrawn(b, row, &n).await) })).await; } if brk("cutnone") { return Ok(false); } on_backend!(self, b => blobs::cut_if_withdrawn(b, row, node).await)')
assert not bad,bad
open(p,'w').write(s)
