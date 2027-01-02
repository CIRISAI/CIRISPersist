//! `ceg-store`: look into a store. There is no `sqlite3` for it, and this is what takes its place.
//!
//! It never changes a store. It opens files for reading only, and gives the log and the index a layer of files
//! ([`look`]) that keeps in memory whatever they write while they open. What they wrote there is what the next
//! open of the store would do, and the tool says it.
//!
//! It refuses a store that another process holds: an erasure or a tidying in the middle of the look would be
//! shown as damage. While it looks it holds the store's lock itself, shared, so several of it can look at once
//! and no store can be opened meanwhile.
//!
//! It does not have the Kernel's rule. It knows what a statement names and its keys only from the index as it is.
#![forbid(unsafe_code)]

#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod check;
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod export;
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod list;
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod raw;
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod say;
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod show;
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod view;
#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
use ceg_store::files::look;

#[cfg(not(all(feature = "redb", feature = "check", any(unix, windows))))]
fn main() {
    eprintln!("ceg-store: this build has no tool in it. Build it with --features check, on a system that has files");
    std::process::exit(2);
}

#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
fn main() {
    std::process::exit(run::run());
}

#[cfg(all(feature = "redb", feature = "check", any(unix, windows)))]
mod run {
    use super::{
        check, export, list,
        raw::LOG_FORMAT,
        say::{line, Stop},
        show,
        view::View,
    };
    use ceg_store::Error;
    use std::{
        ffi::OsString,
        io::{self, BufWriter, Write},
        path::Path,
    };

    const HELP: &str = "\
ceg-store: look into a store, without changing it

  ceg-store list   STORE [--from N] [--to N] [--limit N]   what it holds, then its statements (100 of them)
                        [--by-id]                        in order of their id, not of arrival
  ceg-store list   STORE --facts SPACE                     the keys of this device's own facts in a space
  ceg-store list   STORE --pieces                          the large pieces of bytes, and the files of
                                                           bytes that no record names
  ceg-store show   STORE NUMBER                            one statement, by its number in order of arrival
  ceg-store show   STORE ID                                the same by its id, or all voices of a row by the row's id
  ceg-store show   STORE --key KEY                         the rows under a key, as the index has them
  ceg-store show   STORE --fact SPACE KEY                  one of this device's own facts: its length only
                        [--print-the-secret-value]         and its bytes. They may be a private key
  ceg-store show   STORE --piece HASH                      a large piece of bytes: its length
  ceg-store show   STORE --aside FILE                      what can be read in a file of a lost log that is set aside,
                                                           but no text and no value
  ceg-store check  STORE                                   read everything against its checksums, and compare the
                                                           index with one made again from the log
  ceg-store export STORE [--from N] [--to N]               the statements in order of arrival, a line of JSON each

STORE is the store's folder. Ids and keys are in hex; the key of a fact may be text:abc as well.
No command changes STORE, also if it is damaged: what an open would mend is mended in memory only. A broken index is
told of and not made again; what only an index has is not shown then. An index that broke while a store ran, and was made
again, leaves no trace in the files: only that store tells of it, while it runs.
A file under bytes/ that no record names may be the only copy of a piece. If the list says that the index still names
it: keep the file, and keep the index. Only its record is lost, and that can be made again from a whole file. Without
that mark nobody knows whether it is a piece, was half written, or was to go: do not remove it before that is settled.
Bring old files of a log back only into a copy of STORE: an open can take one for a part that was tidied away, and
delete it. A store that another process holds is refused: stop that process first.
A log of a newer program is refused too, and by this tool earlier than by the store: whichever segment says it.

exit status: 0 done, and for check: all is sound
             1 check: something is damaged. show: not held, or damaged. export: something could not be exported.
               list, show, export: one of the two logs is lost whole, and what is left was given
             2 the tool could not look: the store is held, is not there, cannot be read, or a newer program wrote it
";

    /// The words after the store's folder.
    pub struct Words(Vec<String>);

    impl Words {
        /// An option without a value.
        pub fn flag(&mut self, name: &str) -> bool {
            let i = self.0.iter().position(|w| w == name);
            i.map(|i| self.0.remove(i)).is_some()
        }

        pub fn number(&mut self, name: &str) -> Result<Option<u64>, Stop> {
            let Some(i) = self.0.iter().position(|w| w == name) else { return Ok(None) };
            self.0.remove(i);
            let value = (i < self.0.len()).then(|| self.0.remove(i));
            let n = value.as_deref().and_then(|v| v.parse().ok());
            n.map(Some).ok_or_else(|| Stop::Usage(format!("{name} needs a number")))
        }

        /// The next word that is no option.
        pub fn word(&mut self, what: &str) -> Result<String, Stop> {
            match self.0.first() {
                Some(w) if !w.starts_with("--") => Ok(self.0.remove(0)),
                _ => Err(Stop::Usage(format!("{what} is missing"))),
            }
        }

        pub fn done(&self) -> Result<(), Stop> {
            match self.0.first() {
                None => Ok(()),
                Some(w) => Err(Stop::Usage(format!("what is \"{}\"?", w.escape_debug()))),
            }
        }
    }

    pub fn run() -> i32 {
        let mut out = BufWriter::new(io::stdout().lock());
        let done = command(&mut out).and_then(|code| Ok(out.flush().map(|()| code)?));
        match done {
            Ok(code) => code,
            // whoever read this has enough
            Err(Stop::Out(e)) if e.kind() == io::ErrorKind::BrokenPipe => 2,
            Err(stop) => {
                _ = out.flush();
                let (words, code) = match stop {
                    Stop::Usage(e) => (format!("{e}. ceg-store help says what there is"), 2),
                    Stop::Out(e) => (format!("cannot write: {e}"), 2),
                    Stop::Store(Error::Locked) => (
                        "another process holds this store, and nothing was read. Stop it, or look at a copy \
                         that was made while it was stopped"
                            .into(),
                        2,
                    ),
                    Stop::Newer { file, format } => (
                        format!(
                            "this store was written by a newer program, and this tool is too old for it: {file} has \
                             format {format}, and this tool knows {}. Nothing else was looked at",
                            char::from(LOG_FORMAT)
                        ),
                        2,
                    ),
                    Stop::Store(e @ Error::Damaged { .. }) => (e.to_string(), 1),
                    Stop::Store(e) => (e.to_string(), 2),
                };
                _ = writeln!(io::stderr(), "ceg-store: {}", line(&words));
                code
            }
        }
    }

    /// Show what is left of a store. If one of its logs is lost whole that is said, and in the exit status too.
    fn left(view: &View, show: impl FnOnce(&View) -> Result<i32, Stop>) -> Result<i32, Stop> {
        for (kind, file) in &view.lost {
            let log = kind.words();
            writeln!(io::stderr(), "ceg-store: {log} is lost ({file} cannot be read). This is what is left")?;
        }
        Ok(show(view)?.max(i32::from(!view.lost.is_empty())))
    }

    fn command(out: &mut dyn Write) -> Result<i32, Stop> {
        let mut args = std::env::args_os().skip(1);
        let command = args.next().unwrap_or_default();
        let command = command.to_string_lossy();
        if matches!(&*command, "" | "help" | "--help" | "-h") {
            out.write_all(HELP.as_bytes())?;
            return Ok(if command.is_empty() { 2 } else { 0 });
        }
        if !["list", "show", "check", "export"].contains(&&*command) {
            return Err(Stop::Usage(format!("there is no command \"{}\"", command.escape_debug())));
        }
        let store: OsString = args.next().ok_or_else(|| Stop::Usage("the store's folder is missing".into()))?;
        let words = args.map(|w| w.into_string().map_err(|_| Stop::Usage("a word that is no text".into())));
        let mut words = Words(words.collect::<Result<_, _>>()?);
        // what is asked is read first: a wrong word should not wait for a large store
        let open = || View::open(Path::new(&store));
        match &*command {
            "list" => {
                let ask = list::Ask::read(&mut words)?;
                left(&open()?, |view| list::list(view, &ask, out))
            }
            "show" => {
                let ask = show::Ask::read(&mut words)?;
                left(&open()?, |view| show::show(view, &ask, out))
            }
            "export" => {
                let range = list::Range::read(&mut words)?;
                words.done()?;
                left(&open()?, |view| export::export(view, range, out))
            }
            _ => {
                words.done()?;
                check::check(&open()?, out)
            }
        }
    }
}
