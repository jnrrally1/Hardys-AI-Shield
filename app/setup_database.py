"""Explicitly create a new, empty schema-v2 dashboard database at a chosen path."""

import argparse
import sys

from app.dashboard_data import FreshDatabaseRequired, create_dashboard_database_explicitly


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a fresh local UG iEnabler AI Shield database without touching existing files."
    )
    parser.add_argument(
        "--database",
        required=True,
        help="New database path that does not already exist (for example data/shield-v2.db).",
    )
    arguments = parser.parse_args()
    try:
        created_path = create_dashboard_database_explicitly(arguments.database)
    except (FreshDatabaseRequired, ValueError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(f"Created a fresh schema-v2 database at {created_path}.")
    print("The database is empty and the existing default database was not touched.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
