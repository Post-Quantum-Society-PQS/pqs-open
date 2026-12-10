# SPDX-License-Identifier: Apache-2.0
"""The two rules versions a scan can name (index design 5.2 rules 3 and 4). `control-0` is the shallow scanner,
`classify.Scanner(deep=False)`, whose rules are frozen. `control-1` is the control spec (graph.py, routes.py)."""
import classify

RULES = ("control-0", "control-1")
CONTROL0_EXPORTS = ("Scanner", "cost", "summarise", "describe_node")


