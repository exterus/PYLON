# CLI installation preview

Run `./install.sh --check` or `./install.sh --dry-run` as an ordinary user with Bash and Python 3.8+ on Kali. Both inspect selected tools on PATH, source permissions and destination conflicts. The preview also lists proposed files. Neither supports applying changes.

Exit 0 means the selected checks passed. Exit 1 requests review for an existing installation, missing tools or an unconfirmed OS. Exit 2 blocks the plan for source or destination problems, or indicates invalid arguments. Launch errors may produce other codes.

The proposed wrapper would invoke the versioned launcher by absolute path, forwarding arguments. Existing services, legacy boot commands, telemetry, evidence and audit baselines are outside this plan. A new version alongside an existing CLI requires a future upgrade procedure.

These checks do not validate drivers, capacity, ownership, package versions or installation safety. Recheck destinations and privileges before any future installation. Run `python3 tests/test_install_plan.py` for simulated scenarios.
