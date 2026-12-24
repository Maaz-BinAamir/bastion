# Bastion deployment plan

See the [M6 package and rehearsal](M6.md) for the implemented subset. The wizard, template catalog and automatic provisioning below remain design goals.

## Distribution and startup

Support Cargo builds during development, standalone Linux release binaries and Debian packages in [M6](roadmap.md). Support foreground operation and systemd services. Require explicit opt-in for automatic startup.

The interactive CLI setup wizard checks platform, queue support and permissions, initializes storage and creates the local administrator. Offer optional dashboard onboarding. Start in monitor mode. Require explicit approval before enforcement.

## Installed layout

| Location | Purpose |
| --- | --- |
| `/usr/bin/bastion` | Executable |
| `/etc/bastion/bastion.json` | Versioned JSON application settings |
| `/etc/bastion/policies/` | JSON policy files |
| `/var/lib/bastion/` | SQLite database, models and backups |
| `/var/lib/bastion/checkpoints/` | Audit checkpoints protected from the database writer, including replacement through the parent directory |
| `/var/log/bastion/` | Operational logs |
| `/run/bastion/daemon.sock` | Local daemon socket |

Support path overrides, restrict permissions and isolate development data from installed state.

Use separate JSON files for settings and policies. Only policies define directional defaults. See the [settings example](../examples/bastion.json) and [policy example](../examples/policies/workstation.json). A policy rollback leaves service settings unchanged. Cargo manifests and systemd units retain their native formats.

## Templates and recovery

Ship Workstation, Development, Server, Restrictive, Empty and Demonstration templates. Document assumptions and provide regression tests for each. Restrict Demonstration to the isolated lab.

Allow administrators to select policies, tests, settings, database content and behavioral profiles for backup. Exclude credentials from ordinary exports, including database content. Validate compatibility before replacement. Preserve the independent audit integrity boundary.

## Updates

Keep update checks disabled by default. Allow opt-in checks and require manual installation. Include integrity verification information with release artifacts.

Version each settings, policy and database schema. Reject unsupported future versions before writing. Back up affected state automatically before an explicit migration. Validate the migrated copy before switching and retain the previous version on failure.

## Removal

Standard uninstall removes Bastion services, executable and only its own network integration. Preserve configuration, policies, history and other user data. Require a separate explicit purge confirmation listing the data to remove. Never remove unrelated firewall rules or external backups.
