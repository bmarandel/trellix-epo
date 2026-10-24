#!/usr/bin/env python3
# -*- coding: utf-8 -*-
################################################################################
# Copyright (c) 2026 Benjamin Marandel - All Rights Reserved.
################################################################################

"""
query_export.py

Example for the trellix_epo package: exports the rows of a saved query of
Queries & Reports, or of columns of a table, to a CSV file (or Markdown)
with the values as the console shows them: the console labels of the
columns as headers, dates, IPv4 addresses and the labels of the codes
("Managed", "Unknown failure occurred on property collection") instead of
the raw values of the Web API. Read only.

A table is read page by page (epo.queries.iter_rows()): the Web API sends
all the rows of a query at once, without a limit.

Usage:
    export EPO_URL=https://epo.example.com:8443 EPO_USER=admin
    python3 query_export.py --query "Inactive Agents" -o inactive.csv
    python3 query_export.py --query Alerts --group "Change Control" -o alerts.md
    python3 query_export.py --table EPOEvents --columns DetectedUTC TargetHostName \\
        ThreatName ThreatSeverity ThreatActionTaken -o events.csv
    python3 query_export.py --table EPOLeafNode --columns NodeName LastUpdate --raw
"""

import csv
import datetime
import sys

from epo_connection import connect, parser
from trellix_epo import Query, rows_to_markdown


def text(value):
    """
    Returns a value as CSV text: a date as "YYYY-MM-DD hh:mm:ss" (the time
    of the server), None as ''.
    """
    if value is None:
        return ''
    if isinstance(value, datetime.datetime):
        return value.strftime('%Y-%m-%d %H:%M:%S')
    return str(value)


def main():
    """
    Exports the rows of a saved query or of a table.
    """
    args_parser = parser('Export the rows of an ePO query to CSV or Markdown.')
    source = args_parser.add_mutually_exclusive_group(required=True)
    source.add_argument('--query', help='saved query (name or id)')
    source.add_argument('--table', help='table (target) to read page by page, e.g. EPOEvents')
    args_parser.add_argument('--group', help='query group (for a name used in two groups)')
    args_parser.add_argument('--columns', nargs='+', help='columns of the table')
    args_parser.add_argument('--raw', action='store_true',
                             help='the values as the Web API gives them (codes, raw dates)')
    args_parser.add_argument('-o', '--output', help='file (.csv or .md; default: CSV on stdout)')
    args = args_parser.parse_args()
    epo = connect(args)

    typed = not args.raw
    if args.query:
        query = int(args.query) if args.query.isdigit() else args.query
        rows = epo.queries.run(query, group=args.group, typed=typed)
        labels = epo.queries.labels(query, group=args.group) if rows else {}
    else:
        if not args.columns:
            args_parser.error('--table needs --columns')
        query = Query(args.table).select(*args.columns)
        rows = list(epo.queries.iter_rows(query, typed=typed))
        labels = epo.queries.labels(query) if rows else {}

    if args.output and args.output.lower().endswith('.md'):
        with open(args.output, 'w', encoding='utf-8') as output:
            output.write(rows_to_markdown(rows, labels, args.query or args.table) + '\n')
    else:
        output = open(args.output, 'w', newline='', encoding='utf-8') if args.output \
            else sys.stdout
        columns = list(rows[0]) if rows else []
        writer = csv.writer(output)
        writer.writerow([labels.get(column, column) for column in columns])
        for row in rows:
            writer.writerow([text(row.get(column)) for column in columns])
        if args.output:
            output.close()
    print('{} row(s){}.'.format(len(rows), ' written to ' + args.output if args.output else ''),
          file=sys.stderr)


if __name__ == '__main__':
    main()
