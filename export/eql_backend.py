"""
Sigma to Elastic EQL (FYP-II, proposal Module 7 export list).

The official pysigma-backend-elasticsearch needs pySigma 2.x, and our gate is
built and frozen on pySigma 1.5.1 (with pysigma-backend-sqlite 2.0.0), so this
is a small EQL backend written on pySigma 1.5.1's own TextQueryBackend, the
same base class the official backends use.

Output form:
    process where event.type == "start" and process.executable : "*\\certutil.exe" and ...

- Field names are mapped to Elastic Common Schema (ECS_FIELDS below).
- Strings use EQL ':' which is case-insensitive and supports * and ?
  wildcards, so matching is case-insensitive as the Sigma standard says.
- Supported log sources: process_creation, registry_*, file_event,
  network_connection (the four our generators cover).
- Not checked against a running Elasticsearch: tests compare the text output
  and its structure only.
"""
import re
from typing import ClassVar, Dict, Pattern, Tuple

from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionItem, ConditionNOT, ConditionOR
from sigma.conversion.base import TextQueryBackend
from sigma.conversion.state import ConversionState
from sigma.rule import SigmaRule

ECS_FIELDS = {
    # process_creation
    "Image": "process.executable",
    "CommandLine": "process.command_line",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "OriginalFileName": "process.pe.original_file_name",
    "User": "user.name",
    "IntegrityLevel": "winlog.event_data.IntegrityLevel",
    "Description": "process.pe.description",
    "Product": "process.pe.product",
    "Company": "process.pe.company",
    "CurrentDirectory": "process.working_directory",
    "ProcessId": "process.pid",
    # registry
    "TargetObject": "registry.path",
    "Details": "registry.data.strings",
    "EventType": "event.action",
    # file
    "TargetFilename": "file.path",
    # network
    "DestinationIp": "destination.ip",
    "DestinationPort": "destination.port",
    "DestinationHostname": "destination.domain",
    "SourceIp": "source.ip",
    "SourcePort": "source.port",
    "Protocol": "network.transport",
    "Initiated": "network.direction",
}

EVENT_CATEGORY = {
    "process_creation": ('process', 'event.type == "start"'),
    "registry_set": ("registry", None),
    "registry_add": ("registry", None),
    "registry_delete": ("registry", None),
    "registry_event": ("registry", None),
    "file_event": ("file", None),
    "network_connection": ("network", None),
}


class EqlBackend(TextQueryBackend):
    """Elastic EQL backend for the log sources ATIDEP covers."""

    name: ClassVar[str] = "ATIDEP Elastic EQL backend"
    formats: Dict[str, str] = {"default": "Elastic EQL query"}
    requires_pipeline: bool = False

    precedence: ClassVar[Tuple[ConditionItem, ConditionItem, ConditionItem]] = (ConditionNOT, ConditionAND, ConditionOR)
    parenthesize: bool = True
    group_expression: ClassVar[str] = "({expr})"

    token_separator: str = " "
    or_token: ClassVar[str] = "or"
    and_token: ClassVar[str] = "and"
    not_token: ClassVar[str] = "not"
    eq_token: ClassVar[str] = " : "

    field_quote: ClassVar[str] = "`"
    field_quote_pattern: ClassVar[Pattern] = re.compile(r"^[A-Za-z_][\w.]*$")
    field_quote_pattern_negation: ClassVar[bool] = True

    str_quote: ClassVar[str] = '"'
    escape_char: ClassVar[str] = "\\"
    wildcard_multi: ClassVar[str] = "*"
    wildcard_single: ClassVar[str] = "?"
    add_escaped: ClassVar[str] = "\\"
    bool_values: ClassVar[Dict[bool, str]] = {True: "true", False: "false"}

    re_expression: ClassVar[str] = '{field} regex~ "{regex}"'
    re_escape_char: ClassVar[str] = "\\"
    re_escape: ClassVar[Tuple[str]] = ('"',)

    cidr_expression: ClassVar[str] = 'cidrMatch({field}, "{value}")'

    compare_op_expression: ClassVar[str] = "{field} {operator} {value}"
    compare_operators = None

    field_null_expression: ClassVar[str] = "{field} == null"

    convert_or_as_in: ClassVar[bool] = True
    convert_and_as_in: ClassVar[bool] = False
    in_expressions_allow_wildcards: ClassVar[bool] = True
    field_in_list_expression: ClassVar[str] = "{field} : ({list})"
    or_in_operator: ClassVar[str] = ":"
    list_separator: ClassVar[str] = ", "

    unbound_value_str_expression: ClassVar[str] = None
    unbound_value_num_expression: ClassVar[str] = None
    unbound_value_re_expression: ClassVar[str] = None

    def escape_and_quote_field(self, field_name: str) -> str:
        return super().escape_and_quote_field(ECS_FIELDS.get(field_name, field_name))

    def finalize_query_default(self, rule: SigmaRule, query: str, index: int, state: ConversionState) -> str:
        category = rule.logsource.category or ""
        if category not in EVENT_CATEGORY:
            raise ValueError(f"EQL export does not support log source category {category!r}")
        event, extra = EVENT_CATEGORY[category]
        if extra:
            return f"{event} where {extra} and ({query})"
        return f"{event} where {query}"


def to_eql(rule_yaml: str) -> str:
    """Convert a Sigma rule (YAML text) to an Elastic EQL query."""
    queries = EqlBackend().convert(SigmaCollection.from_yaml(rule_yaml))
    if not queries:
        raise ValueError("EQL backend returned no queries")
    return queries[0]
