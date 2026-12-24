# Restrict enforcement privileges and authenticate local administration

Use privileged initialization and retain only the Linux capabilities needed by the enforcement daemon. Run management under an unprivileged service account. Keep privileged operations narrowly defined and exclude arbitrary command execution.

Use one local dashboard administrator with password authentication through established libraries. Authorize CLI users through the operating system. Require stronger checks for sensitive operations and keep independently protected audit checkpoints. See the [threat model](../security.md).
