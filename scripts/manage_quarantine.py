import argparse
import sys
from pathlib import Path

# Allow the script to import project modules when run directly.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from security.quarantine import (
    is_quarantined,
    quarantine_agent,
    release_agent
)
from security.audit_logger import write_audit_event


def main():
    parser = argparse.ArgumentParser(
        description="Local Agent Quarantine Management"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True
    )

    status_parser = subparsers.add_parser("status")
    status_parser.add_argument("agent_id")

    quarantine_parser = subparsers.add_parser("quarantine")
    quarantine_parser.add_argument("agent_id")
    quarantine_parser.add_argument("reason")

    release_parser = subparsers.add_parser("release")
    release_parser.add_argument("agent_id")

    args = parser.parse_args()

    if args.command == "status":
        if is_quarantined(args.agent_id):
            print(f"{args.agent_id} is QUARANTINED")
        else:
            print(f"{args.agent_id} is NOT quarantined")

    elif args.command == "quarantine":
        quarantine_agent(args.agent_id, args.reason)

        write_audit_event(
            event_type="admin_agent_quarantined",
            agent_id=args.agent_id,
            action="quarantine",
            decision="quarantined",
            reason=args.reason,
            mtls_subject=None
        )

        print(f"{args.agent_id} successfully quarantined")

    elif args.command == "release":
        if release_agent(args.agent_id):
            write_audit_event(
                event_type="admin_agent_released",
                agent_id=args.agent_id,
                action="release",
                decision="allowed",
                reason="Agent released by local administrator",
                mtls_subject=None
            )

            print(f"{args.agent_id} successfully released")
        else:
            write_audit_event(
                event_type="admin_agent_release_noop",
                agent_id=args.agent_id,
                action="release",
                decision="no_change",
                reason="Agent was not quarantined",
                mtls_subject=None
            )

            print(f"{args.agent_id} was not quarantined")


if __name__ == "__main__":
    main()
