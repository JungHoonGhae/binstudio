//! Embedded AI agent skill installer (`binstudio install-skill`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::Serialize;

use crate::{CliError, print_json};

/// Embedded `skills/binstudio/SKILL.md` compiled directly into the `binstudio` binary.
pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/binstudio/SKILL.md");

/// Target AI agent environments supported by `binstudio install-skill`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SkillAgent {
    Claude,
    Codex,
    Cursor,
    All,
}

impl SkillAgent {
    fn selected_targets(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Claude => &[("claude", ".claude/skills/binstudio/SKILL.md")],
            Self::Codex => &[("codex", ".codex/skills/binstudio/SKILL.md")],
            Self::Cursor => &[("cursor", ".cursor/skills/binstudio/SKILL.md")],
            Self::All => &[
                ("claude", ".claude/skills/binstudio/SKILL.md"),
                ("codex", ".codex/skills/binstudio/SKILL.md"),
                ("cursor", ".cursor/skills/binstudio/SKILL.md"),
            ],
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
struct InstallTargetRecord {
    agent: &'static str,
    path: String,
    action: &'static str,
    bytes: usize,
}

/// Executes `binstudio install-skill`.
pub fn run_install_skill(
    agent: SkillAgent,
    dir: Option<PathBuf>,
    dry_run: bool,
    print_only: bool,
    json_out: bool,
) -> Result<(), CliError> {
    if print_only {
        if json_out {
            return print_json(&serde_json::json!({
                "skill": "binstudio",
                "bytes": EMBEDDED_SKILL_MD.len(),
                "content": EMBEDDED_SKILL_MD,
            }));
        }
        let mut stdout = std::io::stdout().lock();
        return stdout
            .write_all(EMBEDDED_SKILL_MD.as_bytes())
            .and_then(|()| stdout.flush())
            .map_err(CliError::Stdout);
    }

    let base_dir = resolve_base_dir(dir)?;
    let targets = plan_targets(&base_dir, agent);
    let mut records = Vec::with_capacity(targets.len());

    for (agent_name, dest_path) in targets {
        let action = if dry_run {
            if dest_path.exists() {
                "would_update"
            } else {
                "would_create"
            }
        } else {
            let existed = dest_path.exists();
            write_atomic_skill_file(&dest_path, EMBEDDED_SKILL_MD.as_bytes()).map_err(|e| {
                CliError::Runtime(format!(
                    "failed to install skill to {}: {e}",
                    dest_path.display()
                ))
            })?;
            if existed { "updated" } else { "created" }
        };

        records.push(InstallTargetRecord {
            agent: agent_name,
            path: dest_path.to_string_lossy().into_owned(),
            action,
            bytes: EMBEDDED_SKILL_MD.len(),
        });
    }

    if json_out {
        return print_json(&serde_json::json!({
            "skill": "binstudio",
            "base_dir": base_dir.to_string_lossy(),
            "dry_run": dry_run,
            "bytes": EMBEDDED_SKILL_MD.len(),
            "targets": records,
        }));
    }

    if dry_run {
        outln!(
            "Dry run for BinStudio skill ({} bytes, base: {}):",
            EMBEDDED_SKILL_MD.len(),
            base_dir.display()
        )?;
    } else {
        outln!(
            "Installed BinStudio skill ({} bytes, base: {}):",
            EMBEDDED_SKILL_MD.len(),
            base_dir.display()
        )?;
    }
    for rec in &records {
        outln!("  [{:<12}] {:<6} -> {}", rec.action, rec.agent, rec.path)?;
    }
    Ok(())
}

fn resolve_base_dir(explicit: Option<PathBuf>) -> Result<PathBuf, CliError> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            CliError::Runtime(
                "cannot resolve HOME directory; pass --dir <path> explicitly".to_string(),
            )
        })
}

fn plan_targets(base_dir: &Path, agent: SkillAgent) -> Vec<(&'static str, PathBuf)> {
    agent
        .selected_targets()
        .iter()
        .map(|&(name, rel)| (name, base_dir.join(rel)))
        .collect()
}

fn write_atomic_skill_file(dest_path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let parent = dest_path
        .parent()
        .ok_or_else(|| std::io::Error::other("destination has no parent directory"))?;
    fs::create_dir_all(parent)?;

    let tmp_path = parent.join(format!(".SKILL.md.tmp.{}", std::process::id()));
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(contents)?;
        file.flush()?;
        file.sync_all()?;
    }

    fs::rename(&tmp_path, dest_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_skill_has_expected_metadata_and_no_em_dash() {
        assert!(EMBEDDED_SKILL_MD.contains("name: binstudio"));
        assert!(EMBEDDED_SKILL_MD.contains("binstudio mcp-bridge --latest"));
        assert!(!EMBEDDED_SKILL_MD.contains('—'));
        for legacy in [concat!("hex", "veil"), concat!("un", "bin")] {
            assert!(!EMBEDDED_SKILL_MD.to_ascii_lowercase().contains(legacy));
        }
    }

    #[test]
    fn plan_targets_covers_all_agents() {
        let base = Path::new("/tmp/skill_base");
        let claude = plan_targets(base, SkillAgent::Claude);
        assert_eq!(claude.len(), 1);
        assert_eq!(claude[0].1, base.join(".claude/skills/binstudio/SKILL.md"));

        let codex = plan_targets(base, SkillAgent::Codex);
        assert_eq!(codex.len(), 1);
        assert_eq!(codex[0].1, base.join(".codex/skills/binstudio/SKILL.md"));

        let cursor = plan_targets(base, SkillAgent::Cursor);
        assert_eq!(cursor.len(), 1);
        assert_eq!(cursor[0].1, base.join(".cursor/skills/binstudio/SKILL.md"));

        let all = plan_targets(base, SkillAgent::All);
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn atomic_install_dry_run_and_idempotent_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");

        run_install_skill(
            SkillAgent::All,
            Some(dir.path().to_path_buf()),
            true,
            false,
            false,
        )
        .expect("dry run");
        assert!(!dir.path().join(".claude").exists());
        assert!(!dir.path().join(".codex").exists());
        assert!(!dir.path().join(".cursor").exists());

        run_install_skill(
            SkillAgent::All,
            Some(dir.path().to_path_buf()),
            false,
            false,
            false,
        )
        .expect("install all");

        for rel in [
            ".claude/skills/binstudio/SKILL.md",
            ".codex/skills/binstudio/SKILL.md",
            ".cursor/skills/binstudio/SKILL.md",
        ] {
            let p = dir.path().join(rel);
            assert!(p.exists(), "missing installed skill at {}", p.display());
            let content = fs::read_to_string(&p).expect("read skill");
            assert_eq!(content, EMBEDDED_SKILL_MD);
        }

        // Corrupt one installed file and verify re-running upgrades it idempotently.
        let codex_file = dir.path().join(".codex/skills/binstudio/SKILL.md");
        fs::write(&codex_file, "stale content").expect("write stale");
        run_install_skill(
            SkillAgent::Codex,
            Some(dir.path().to_path_buf()),
            false,
            false,
            false,
        )
        .expect("re-run upgrade");
        assert_eq!(
            fs::read_to_string(&codex_file).expect("read upgraded"),
            EMBEDDED_SKILL_MD
        );
    }
}
