# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 VULNCLAW Authors (see README & LICENSE)
#
# 2026-11-16 (Q4/Fix3): pure-function ports of >=30 sqlmap tamper scripts
# (thirdparty/sqlmap/tamper/*.py) as string->string operators. No sqlmap
# runtime imports (lib.core.*), no subprocess, no IO: the subprocess-pinning
# guard (tests/test_tool_wiring_regressions.py::_SRC_SUBPROCESS_BASELINE=36)
# and import cost both stay untouched. Transforms follow the upstream
# docstring examples; randomizing tampers use module-level random so callers
# can seed deterministically via PayloadMutator(seed=...).
"""sqlmap tamper operator library (pure-function ports).

Naming contract: the module name tamper_operators matches its single
responsibility -- porting sqlmap tamper payload transforms into pure
string->string functions consumed by PayloadMutator in the mutate_combine
ladder under the operator family "tamper"; it does not handle engine
scheduling or finding adjudication.
"""
import base64
import random
import re
from typing import Callable, Dict, List

__all__ = [
    "TAMPER_OPERATORS",
    "TAMPER_FAMILY",
    "apply_tamper",
    "tamper_family",
]

TAMPER_FAMILY = "tamper"

_RE_HEX_PAIR = re.compile(r"[0-9A-Fa-f]{2}")

_SQL_KW = (
    "SELECT", "INSERT", "UPDATE", "DELETE", "WHERE", "FROM", "UNION",
    "ALL", "AND", "OR", "ORDER", "GROUP", "BY", "HAVING", "LIMIT",
)
_RE_SQL_KW = re.compile(r"(?i)\b(" + "|".join(_SQL_KW) + r")\b")


def _rand_ascii(n: int) -> str:
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") for _ in range(n))


def _space_to(payload: str, repl) -> str:
    """Replace whitespace outside quotes with repl (str or per-space callable)."""
    retVal = ""
    quote = doublequote = False
    for ch in payload:
        if ch == "'" and not doublequote:
            quote = not quote
        elif ch == '"' and not quote:
            doublequote = not doublequote
        if not quote and not doublequote and ch.isspace():
            retVal += repl() if callable(repl) else repl
        else:
            retVal += ch
    return retVal


# ---------------------------------------------------------------- space family

def _t_space2comment(payload: str) -> str:
    # sqlmap space2comment: ' ' -> '/**/'
    return payload.replace(" ", "/**/") if payload else payload


def _t_space2plus(payload: str) -> str:
    # sqlmap space2plus: ' ' -> '+'
    return payload.replace(" ", "+") if payload else payload


def _t_space2morecomment(payload: str) -> str:
    # sqlmap space2morecomment (MySQL): ' ' -> '/**_**/'
    return payload.replace(" ", "/**_**/") if payload else payload


def _t_space2dash(payload: str) -> str:
    # sqlmap space2dash (MSSQL/SQLite): ' ' -> --<rand>%0A (quote-aware)
    return _space_to(payload, lambda: "--" + _rand_ascii(random.randint(6, 12)) + "%0A") if payload else payload


def _t_space2mysqldash(payload: str) -> str:
    # sqlmap space2mysqldash (MySQL/MSSQL): ' ' -> --%0A (quote-aware)
    return _space_to(payload, "--%0A") if payload else payload


def _t_space2hash(payload: str) -> str:
    # sqlmap space2hash (MySQL): ' ' -> #<rand>%0A, URL-encoded as %23
    return _space_to(payload, lambda: "%23" + _rand_ascii(random.randint(6, 12)) + "%0A") if payload else payload


def _t_space2mssqlhash(payload: str) -> str:
    # sqlmap space2mssqlhash (MySQL '#' comment): ' ' -> %23%0A
    return _space_to(payload, "%23%0A") if payload else payload


def _t_space2mssqlblank(payload: str) -> str:
    # sqlmap space2mssqlblank (MSSQL): ' ' -> random valid blank (%01..%10)
    blanks = ('%01', '%02', '%03', '%04', '%05', '%06', '%07', '%08', '%09',
              '%0A', '%0B', '%0C', '%0D', '%0E', '%0F', '%10')
    return _space_to(payload, lambda: random.choice(blanks)) if payload else payload


def _t_space2mysqlblank(payload: str) -> str:
    # sqlmap space2mysqlblank (MySQL): ' ' -> random valid blank
    blanks = ('%09', '%0A', '%0C', '%0D', '%0B', '%A0')
    return _space_to(payload, lambda: random.choice(blanks)) if payload else payload


def _t_space2randomblank(payload: str) -> str:
    # sqlmap space2randomblank (multi-DBMS): ' ' -> random valid blank
    blanks = ("%09", "%0A", "%0C", "%0D")
    return _space_to(payload, lambda: random.choice(blanks)) if payload else payload


# --------------------------------------------------------- quote/symbol family

def _t_apostrophemask(payload: str) -> str:
    # sqlmap apostrophemask: ' -> UTF-8 full-width %EF%BC%87
    return payload.replace("'", "%EF%BC%87") if payload else payload


def _t_apostrophenullencode(payload: str) -> str:
    # sqlmap apostrophenullencode: ' -> illegal double unicode %00%27
    return payload.replace("'", "%00%27") if payload else payload


def _t_appendnullbyte(payload: str) -> str:
    # sqlmap appendnullbyte (Access): append %00
    return payload + "%00" if payload else payload


def _t_escapequotes(payload: str) -> str:
    # sqlmap escapequotes: slash-escape single and double quotes
    return payload.replace("'", "\\'").replace('"', '\\"') if payload else payload


def _t_unmagicquotes(payload: str) -> str:
    # sqlmap unmagicquotes: first ' -> %bf%27, then strip AND x=x pairs, add trailing -- -
    retVal = payload
    if payload:
        found = False
        retVal = ""
        for ch in payload:
            if ch == "'" and not found:
                retVal += "%bf%27"
                found = True
            else:
                retVal += ch
        if found:
            stripped = re.sub(r"(?i)\s*(AND|OR)[\s(]+([^\s]+)\s*(=|LIKE)\s*\2", "", retVal)
            retVal = (stripped if stripped != retVal else retVal) + "-- -"
    return retVal


def _t_symboliclogical(payload: str) -> str:
    # sqlmap symboliclogical: AND -> %26%26, OR -> %7C%7C
    retVal = payload
    if payload:
        retVal = re.sub(r"(?i)\bAND\b", "%26%26",
                        re.sub(r"(?i)\bOR\b", "%7C%7C", payload))
    return retVal


def _t_sp_password(payload: str) -> str:
    # sqlmap sp_password (MSSQL): append sp_password to hide from T-SQL logs
    return payload + " sp_password" if payload else payload


# ---------------------------------------------------------------- encode family

def _t_base64encode(payload: str) -> str:
    # sqlmap base64encode: whole payload -> base64
    return base64.b64encode(payload.encode("utf-8", "replace")).decode("ascii") if payload else payload


def _t_charencode(payload: str) -> str:
    # sqlmap charencode: URL-encode every char, pass through existing %XX
    retVal = ""
    i = 0
    while i < len(payload):
        if payload[i] == '%' and i + 2 < len(payload) and _RE_HEX_PAIR.match(payload[i + 1:i + 3]):
            retVal += payload[i:i + 3]
            i += 3
        else:
            retVal += "%%%X" % ord(payload[i])
            i += 1
    return retVal


def _t_chardoubleencode(payload: str) -> str:
    # sqlmap chardoubleencode: double URL-encode every char, existing %XX -> %25XX
    retVal = ""
    i = 0
    while i < len(payload):
        if payload[i] == '%' and i + 2 < len(payload) and _RE_HEX_PAIR.match(payload[i + 1:i + 3]):
            retVal += "%25" + payload[i + 1:i + 3]
            i += 3
        else:
            retVal += "%%25%02X" % ord(payload[i])
            i += 1
    return retVal


def _t_htmlencode(payload: str) -> str:
    # sqlmap htmlencode: decode existing &#N; then encode all non-word chars
    if not payload:
        return payload
    payload = re.sub(r"&#(\d+);", lambda m: chr(int(m.group(1))), payload)
    payload = re.sub(r"[^\w]", lambda m: "&#%d;" % ord(m.group(0)), payload)
    return payload


def _t_percentage(payload: str) -> str:
    # sqlmap percentage (ASP): prefix every char with %, keep existing %XX
    retVal = ""
    i = 0
    while i < len(payload):
        if payload[i] == '%' and i + 2 < len(payload) and _RE_HEX_PAIR.match(payload[i + 1:i + 3]):
            retVal += payload[i:i + 3]
            i += 3
        else:
            retVal += '%' + payload[i]
            i += 1
    return retVal


# ------------------------------------------------------- operator/keyword family

def _t_between(payload: str) -> str:
    # sqlmap between: '>' -> NOT BETWEEN 0 AND, '=' -> BETWEEN x AND x
    retVal = payload
    if payload:
        retVal = re.sub(r"(?i)(\b\w+)\s*(?<![<])>(?!=)\s*(\w+)", r"\g<1> NOT BETWEEN 0 AND \g<2>", retVal)
        retVal = re.sub(r"(?i)(\b\w+)\s*(?<![<>!=])=(?!=)\s*(\w+)", r"\g<1> BETWEEN \g<2> AND \g<2>", retVal)
    return retVal


def _t_greatest(payload: str) -> str:
    # sqlmap greatest: 'a > b' -> GREATEST(a,b+1)=a
    return re.sub(r"(?i)(\b\w+)\s*(?<![<])>(?!=)\s*(\w+)", r"GREATEST(\g<1>,\g<2>+1)=\g<1>", payload) if payload else payload


def _t_least(payload: str) -> str:
    # sqlmap least: 'a > b' -> LEAST(a,b+1)=b+1
    return re.sub(r"(?i)(\b\w+)\s*(?<![<])>(?!=)\s*(\w+)", r"LEAST(\g<1>,\g<2>+1)=\g<2>+1", payload) if payload else payload


def _t_equaltolike(payload: str) -> str:
    # sqlmap equaltolike: '=' -> LIKE (skip compound operators)
    return re.sub(r"\s*(?<![<>!=])=(?!=)\s*", " LIKE ", payload) if payload else payload


def _t_equaltorlike(payload: str) -> str:
    # sqlmap equaltorlike: '=' -> RLIKE (skip compound operators)
    return re.sub(r"\s*(?<![<>!=])=(?!=)\s*", " RLIKE ", payload) if payload else payload


def _t_informationschemacomment(payload: str) -> str:
    # sqlmap informationschemacomment: information_schema. -> information_schema/**/.
    retVal = payload
    if payload:
        retVal = re.sub(r"(?i)(information_schema)\.", r"\g<1>/**/.", payload)
    return retVal


def _t_commalesslimit(payload: str) -> str:
    # sqlmap commalesslimit (MySQL): LIMIT M, N -> LIMIT N OFFSET M
    retVal = payload
    if payload:
        retVal = re.sub(r"(?i)\b(LIMIT)\s+(\d+)\s*,\s*(\d+)", r"\g<1> \g<3> OFFSET \g<2>", retVal)
    return retVal


def _t_commentbeforeparentheses(payload: str) -> str:
    # sqlmap commentbeforeparentheses: fn( -> fn/**/(
    return re.sub(r"(\w+)\(", r"\g<1>/**/(", payload) if payload else payload


def _t_concat2concatws(payload: str) -> str:
    # sqlmap concat2concatws (MySQL): CONCAT( -> CONCAT_WS(MID(CHAR(0), 0, 0),
    return re.sub(r"(?i)\bCONCAT\(", "CONCAT_WS(MID(CHAR(0), 0, 0),", payload) if payload else payload


def _t_multiplespaces(payload: str) -> str:
    # sqlmap multiplespaces: pad SQL keywords with extra spaces
    return _RE_SQL_KW.sub(lambda m: "     %s     " % m.group(0), payload) if payload else payload


def _t_unionalltounion(payload: str) -> str:
    # sqlmap unionalltounion: UNION ALL SELECT -> UNION SELECT
    return re.sub(r"(?i)UNION\s+ALL\s+SELECT", "UNION SELECT", payload) if payload else payload


def _t_0eunion(payload: str) -> str:
    # sqlmap 0eunion (MySQL/MSSQL): <int> UNION -> <int>e0UNION
    return re.sub(r"(?i)(\d+)\s+(UNION )", r"\g<1>e0\g<2>", payload) if payload else payload


def _t_dunion(payload: str) -> str:
    # sqlmap dunion (Oracle): <int> UNION -> <int>DUNION
    return re.sub(r"(?i)(\d+)\s+(UNION )", r"\g<1>D\g<2>", payload) if payload else payload


def _t_misunion(payload: str) -> str:
    # sqlmap misunion (MySQL): ' UNION -> -.1UNION
    return re.sub(r"(?i)\s+(UNION )", r"-.1\g<1>", payload) if payload else payload


def _t_halfversionedmorekeywords(payload: str) -> str:
    # sqlmap halfversionedmorekeywords (MySQL <5.1): keyword -> /*!0keyword*/
    retVal = payload
    if payload:
        for kw in _SQL_KW:
            retVal = re.sub(r"(?i)\b(%s)\b" % kw, r"/*!0\g<1>*/", retVal)
    return retVal


def _t_versionedkeywords(payload: str) -> str:
    # sqlmap versionedkeywords (MySQL): keyword -> /*!30963keyword*/
    retVal = payload
    if payload:
        for kw in _SQL_KW:
            retVal = re.sub(r"(?i)\b(%s)\b" % kw, r"/*!30963\g<1>*/", retVal)
    return retVal


# ------------------------------------------------------- case / function family

def _case_outside_quotes(payload: str, fn) -> str:
    retVal = ""
    quote = doublequote = False
    for ch in payload:
        if ch == "'" and not doublequote:
            quote = not quote
        elif ch == '"' and not quote:
            doublequote = not doublequote
        if not quote and not doublequote and ch.isalpha():
            retVal += fn(ch)
        else:
            retVal += ch
    return retVal


def _t_randomcase(payload: str) -> str:
    # sqlmap randomcase: random-case letters outside quotes
    return _case_outside_quotes(payload, lambda c: c.upper() if random.random() > 0.5 else c.lower()) if payload else payload


def _t_lowercase(payload: str) -> str:
    # sqlmap lowercase: lowercase letters outside quotes
    return _case_outside_quotes(payload, str.lower) if payload else payload


def _t_uppercase(payload: str) -> str:
    # sqlmap uppercase: uppercase letters outside quotes
    return _case_outside_quotes(payload, str.upper) if payload else payload


def _t_modsecurityversioned(payload: str) -> str:
    # sqlmap modsecurityversioned (MySQL): embrace query with /*!30963...*/
    retVal = payload
    if payload:
        postfix = ''
        for comment in ('#', '--', '/*'):
            if comment in payload:
                postfix = payload[payload.find(comment):]
                payload = payload[:payload.find(comment)]
                break
        if ' ' in payload:
            retVal = "%s /*!30963%s*/%s" % (payload[:payload.find(' ')], payload[payload.find(' ') + 1:], postfix)
    return retVal


def _t_modsecurityzeroversioned(payload: str) -> str:
    # sqlmap modsecurityzeroversioned (MySQL): embrace query with /*!00000...*/
    retVal = payload
    if payload:
        postfix = ''
        for comment in ('#', '--', '/*'):
            if comment in payload:
                postfix = payload[payload.find(comment):]
                payload = payload[:payload.find(comment)]
                break
        if ' ' in payload:
            retVal = "%s /*!00000%s*/%s" % (payload[:payload.find(' ')], payload[payload.find(' ') + 1:], postfix)
    return retVal


def _t_ifnull2ifisnull(payload: str) -> str:
    # sqlmap ifnull2ifisnull (MySQL/SQLite): IFNULL(A,B) -> IF(ISNULL(A),B,A)
    retVal = payload
    if not payload:
        return retVal
    while True:
        m = re.search(r"(?i)\bIFNULL\(", retVal)
        if not m:
            break
        start = m.end()
        depth = 1
        i = start
        quote = False
        while i < len(retVal) and depth > 0:
            ch = retVal[i]
            if ch == "'" and not (i > 0 and retVal[i - 1] == "\\"):
                quote = not quote
            elif not quote:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
            i += 1
        if depth != 0:
            break
        inner = retVal[start:i - 1]
        depth2 = 0
        comma = None
        q2 = False
        for j, ch in enumerate(inner):
            if ch == "'" and not (j > 0 and inner[j - 1] == "\\"):
                q2 = not q2
            elif not q2:
                if ch == "(":
                    depth2 += 1
                elif ch == ")":
                    depth2 -= 1
                elif ch == "," and depth2 == 0:
                    comma = j
                    break
        if comma is None:
            break
        a = inner[:comma]
        b = inner[comma + 1:]
        retVal = retVal[:m.start()] + "IF(ISNULL(%s),%s,%s)" % (a, b, a) + retVal[i:]
    return retVal


# ---------------------------------------------------------------- registry

TAMPER_OPERATORS: Dict[str, Callable[[str], str]] = {
    "space2comment": _t_space2comment,
    "space2plus": _t_space2plus,
    "space2morecomment": _t_space2morecomment,
    "space2dash": _t_space2dash,
    "space2mysqldash": _t_space2mysqldash,
    "space2hash": _t_space2hash,
    "space2mssqlhash": _t_space2mssqlhash,
    "space2mssqlblank": _t_space2mssqlblank,
    "space2mysqlblank": _t_space2mysqlblank,
    "space2randomblank": _t_space2randomblank,
    "apostrophemask": _t_apostrophemask,
    "apostrophenullencode": _t_apostrophenullencode,
    "appendnullbyte": _t_appendnullbyte,
    "escapequotes": _t_escapequotes,
    "unmagicquotes": _t_unmagicquotes,
    "symboliclogical": _t_symboliclogical,
    "sp_password": _t_sp_password,
    "base64encode": _t_base64encode,
    "charencode": _t_charencode,
    "chardoubleencode": _t_chardoubleencode,
    "htmlencode": _t_htmlencode,
    "percentage": _t_percentage,
    "between": _t_between,
    "greatest": _t_greatest,
    "least": _t_least,
    "equaltolike": _t_equaltolike,
    "equaltorlike": _t_equaltorlike,
    "informationschemacomment": _t_informationschemacomment,
    "commalesslimit": _t_commalesslimit,
    "commentbeforeparentheses": _t_commentbeforeparentheses,
    "concat2concatws": _t_concat2concatws,
    "multiplespaces": _t_multiplespaces,
    "unionalltounion": _t_unionalltounion,
    "0eunion": _t_0eunion,
    "dunion": _t_dunion,
    "misunion": _t_misunion,
    "halfversionedmorekeywords": _t_halfversionedmorekeywords,
    "versionedkeywords": _t_versionedkeywords,
    "randomcase": _t_randomcase,
    "lowercase": _t_lowercase,
    "uppercase": _t_uppercase,
    "modsecurityversioned": _t_modsecurityversioned,
    "modsecurityzeroversioned": _t_modsecurityzeroversioned,
    "ifnull2ifisnull": _t_ifnull2ifisnull,
}


def apply_tamper(name: str, payload: str) -> str:
    """Apply one registered tamper by name; unknown name returns payload unchanged."""
    fn = TAMPER_OPERATORS.get(name)
    if fn is None or not payload:
        return payload
    try:
        return fn(payload)
    except Exception:  # noqa: BLE001 - a single tamper must never break the mutation ladder
        return payload


def tamper_family(payload: str) -> List[str]:
    """Apply every registered tamper; return de-duplicated changed variants (order-stable)."""
    if not payload:
        return []
    seen = set()
    result: List[str] = []
    for name, fn in TAMPER_OPERATORS.items():
        try:
            v = fn(payload)
        except Exception:  # noqa: BLE001 - skip a broken tamper, keep the family going
            continue
        if v and v != payload and v not in seen:
            seen.add(v)
            result.append(v)
    return result
