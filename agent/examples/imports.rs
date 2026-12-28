//! Lists the libraries Windows programs and libraries import, as their PE
//! import tables name them (delay-loaded ones too), and fails if any isn't
//! one of Windows' own on the list below. The Visual C++ runtime's and the C
//! runtime's aren't on it (`VCRUNTIME*.dll`, `MSVCP*.dll`,
//! `api-ms-win-crt-*.dll`): everything we ship has them linked in
//! (`.cargo/config.toml` here and in `../core`, and
//! `../app/windows/CMakeLists.txt`), because Windows doesn't start a program
//! that needs them on a computer nobody has installed them on, and because
//! the update task runs the agent as SYSTEM, which must take libraries only
//! from System32 (DESIGN.md, "The update task (Windows)"). CI and the
//! release check their builds with this:
//!
//!   cargo run --example imports -- <program or folder>...
//!
//! In a folder it checks every Windows program and library, whatever its
//! name, and one there may also import another that's beside it. It only
//! reads the files, so it runs anywhere. It doesn't see what a program loads
//! by name once it runs: for that, a release has to open on a computer with
//! nothing but Windows on it.

use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

/// The libraries of Windows' own that what we ship may import, in lowercase:
/// ones Windows 10 (since version 1903) and Windows 11 have in System32, or
/// answer for (the `api-ms-win-core-` names). One that isn't here stops a
/// release. Before you add it, see that a computer with nothing but Windows
/// on it has it.
const WINDOWS: &[&str] = &[
    "advapi32.dll",
    "api-ms-win-core-path-l1-1-0.dll",
    "api-ms-win-core-realtime-l1-1-1.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "api-ms-win-core-winrt-l1-1-0.dll",
    "bcrypt.dll",
    "bcryptprimitives.dll",
    "combase.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "crypt32.dll",
    "d3d9.dll",
    "dbghelp.dll",
    "dwmapi.dll",
    "dxgi.dll",
    "gdi32.dll",
    "imm32.dll",
    "iphlpapi.dll",
    "kernel32.dll",
    "ntdll.dll",
    "ole32.dll",
    "oleacc.dll",
    "oleaut32.dll",
    "opengl32.dll",
    "propsys.dll",
    "psapi.dll",
    "rpcrt4.dll",
    "shell32.dll",
    "shlwapi.dll",
    "uiautomationcore.dll",
    "user32.dll",
    "webauthn.dll",
    "winmm.dll",
    "ws2_32.dll",
    "wtsapi32.dll",
];

fn main() -> ExitCode {
    let given: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    if given.is_empty() {
        eprintln!("usage: imports <program or folder>...");
        return ExitCode::from(2);
    }
    let mut ok = true;
    for path in &given {
        if let Err(problem) = check(path) {
            eprintln!("{problem}");
            ok = false;
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// One program, or every one in a folder: an error is what's wrong with it,
/// a line for each problem.
fn check(path: &Path) -> Result<(), String> {
    if !path.is_dir() {
        return check_program(path, &[]);
    }
    let mut programs = Vec::new();
    programs_in(path, &mut programs).map_err(|e| format!("{}: {e}", path.display()))?;
    if programs.is_empty() {
        return Err(format!(
            "{}: there's no Windows program in it",
            path.display()
        ));
    }
    let problems: Vec<String> = programs
        .iter()
        .filter_map(|program| {
            let beside: Vec<String> = programs
                .iter()
                .filter(|other| other.parent() == program.parent())
                .map(|other| name(other))
                .collect();
            check_program(program, &beside).err()
        })
        .collect();
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

/// The Windows programs and libraries in a folder and the ones inside it:
/// the files that start as one does, and any that's named as one.
fn programs_in(folder: &Path, found: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries = fs::read_dir(folder)?
        .map(|entry| Ok(entry?.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    entries.sort();
    for path in entries {
        if path.is_dir() {
            programs_in(&path, found)?;
        } else if [".exe", ".dll"]
            .iter()
            .any(|end| name(&path).ends_with(end))
            || fs::read(&path)?.starts_with(b"MZ")
        {
            found.push(path);
        }
    }
    Ok(())
}

/// A file's name, in lowercase, as Windows compares them.
fn name(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn check_program(program: &Path, beside: &[String]) -> Result<(), String> {
    let program_name = program.display();
    let imports = fs::read(program)
        .map_err(|e| e.to_string())
        .and_then(|bytes| imports(&bytes))
        .map_err(|e| format!("{program_name}: {e}"))?;
    println!("{program_name} imports {}", imports.join(", "));
    let others = not_there(&imports, beside);
    if others.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{program_name} needs {}, which a computer with nothing but Windows on it may not have. If it's the C or C++ runtime (VCRUNTIME, MSVCP, api-ms-win-crt), it isn't built with the runtime linked in.",
        others.join(", ")
    ))
}

/// The libraries that are neither Windows' own nor beside the program.
fn not_there<'a>(imports: &'a [String], beside: &[String]) -> Vec<&'a str> {
    imports
        .iter()
        .filter(|import| {
            let import = import.to_ascii_lowercase();
            !WINDOWS.contains(&import.as_str()) && !beside.contains(&import)
        })
        .map(String::as_str)
        .collect()
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16, String> {
    bytes
        .get(at..at + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| "it ends early".to_owned())
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, String> {
    bytes
        .get(at..at + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| "it ends early".to_owned())
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64, String> {
    Ok(u64::from(u32_at(bytes, at)?) | u64::from(u32_at(bytes, at + 4)?) << 32)
}

struct Section {
    address: u32,
    size: u32,
    offset: u32,
}

/// The names of the libraries a PE file imports, in its import table's
/// order, then its delay-load table's.
fn imports(bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.get(..2) != Some(b"MZ") {
        return Err("it isn't a Windows program".into());
    }
    let pe = u32_at(bytes, 0x3c)? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("it isn't a Windows program".into());
    }
    let coff = pe + 4;
    let sections = u16_at(bytes, coff + 2)? as usize;
    let optional = coff + 20;
    let optional_size = u16_at(bytes, coff + 16)? as usize;
    // PE32 or PE32+: where the image base and the data directories are.
    let (base, directories, count) = match u16_at(bytes, optional)? {
        0x10b => (
            u64::from(u32_at(bytes, optional + 28)?),
            optional + 96,
            u32_at(bytes, optional + 92)?,
        ),
        0x20b => (
            u64_at(bytes, optional + 24)?,
            optional + 112,
            u32_at(bytes, optional + 108)?,
        ),
        other => {
            return Err(format!(
                "its optional header is of an unknown kind ({other:#x})"
            ))
        }
    };
    let table: Vec<Section> = (0..sections)
        .map(|i| {
            let at = optional + optional_size + 40 * i;
            Ok(Section {
                size: u32_at(bytes, at + 8)?.max(u32_at(bytes, at + 16)?),
                address: u32_at(bytes, at + 12)?,
                offset: u32_at(bytes, at + 20)?,
            })
        })
        .collect::<Result<_, String>>()?;
    let file_offset = |rva: u32| -> Result<usize, String> {
        table
            .iter()
            .find(|s| rva >= s.address && rva - s.address < s.size)
            .map(|s| (s.offset + (rva - s.address)) as usize)
            .ok_or_else(|| format!("address {rva:#x} is in no section"))
    };
    let name_at = |rva: u32| -> Result<String, String> {
        let start = file_offset(rva)?;
        let rest = bytes.get(start..).ok_or("a name is past its end")?;
        let end = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or("a name doesn't end")?;
        Ok(String::from_utf8_lossy(&rest[..end]).into_owned())
    };
    let directory = |index: u32| -> Result<Option<u32>, String> {
        if index >= count {
            return Ok(None);
        }
        let rva = u32_at(bytes, directories + 8 * index as usize)?;
        Ok((rva != 0).then_some(rva))
    };

    let mut names = Vec::new();
    // The import table: 20-byte entries, the library's name at 12, ending
    // with an empty one.
    if let Some(rva) = directory(1)? {
        let mut at = file_offset(rva)?;
        loop {
            let name = u32_at(bytes, at + 12)?;
            if name == 0 && u32_at(bytes, at + 16)? == 0 {
                break;
            }
            names.push(name_at(name)?);
            at += 20;
        }
    }
    // The delay-load table: 32-byte entries, attributes at 0 and the name
    // at 4: an address relative to the image, or in old ones a whole one.
    if let Some(rva) = directory(13)? {
        let mut at = file_offset(rva)?;
        loop {
            let attributes = u32_at(bytes, at)?;
            let name = u32_at(bytes, at + 4)?;
            if attributes == 0 && name == 0 {
                break;
            }
            let name = if attributes & 1 == 1 {
                name
            } else {
                u32::try_from(u64::from(name).saturating_sub(base))
                    .map_err(|_| "a delay-loaded library's name is out of range")?
            };
            names.push(name_at(name)?);
            at += 32;
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn only_windows_own_libraries_and_the_ones_beside_it_pass() {
        let beside = names(&["flutter_windows.dll", "passbundle.exe"]);
        let app = names(&["KERNEL32.dll", "flutter_windows.dll", "USER32.dll"]);
        assert_eq!(not_there(&app, &beside), Vec::<&str>::new());
        assert_eq!(not_there(&app, &[]), ["flutter_windows.dll"]);
        // The runtimes, which the app needed until they were linked in, and a
        // library nobody has looked at.
        let runtimes = names(&[
            "MSVCP140.dll",
            "VCRUNTIME140.dll",
            "VCRUNTIME140_1.dll",
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "KERNEL32.dll",
            "new.dll",
        ]);
        assert_eq!(
            not_there(&runtimes, &beside),
            [
                "MSVCP140.dll",
                "VCRUNTIME140.dll",
                "VCRUNTIME140_1.dll",
                "api-ms-win-crt-runtime-l1-1-0.dll",
                "new.dll"
            ]
        );
    }

    #[test]
    fn a_folder_is_checked_by_what_is_in_its_files() {
        let folder = std::env::temp_dir().join(format!("imports-{}", std::process::id()));
        let inner = folder.join("data");
        fs::create_dir_all(&inner).unwrap();
        fs::write(folder.join("readme.txt"), "MIT").unwrap();
        let problem = check(&folder).unwrap_err();
        assert!(problem.ends_with("there's no Windows program in it"));
        // One without a program's name, and one that only has the name.
        fs::write(inner.join("plugin"), "MZ").unwrap();
        fs::write(folder.join("Empty.DLL"), "").unwrap();
        let problem = check(&folder).unwrap_err();
        assert_eq!(problem.lines().count(), 2, "{problem}");
        assert!(problem.contains("plugin") && problem.contains("Empty.DLL"));
        fs::remove_dir_all(&folder).unwrap();
    }
}
