from dataclasses import dataclass
from typing import Literal


TokenType = Literal[
    "IDENT",
    "STRING",
    "NUMBER",
    "OP",
    "AND",
    "OR",
    "NOT",
    "CONTAINS",
    "MATCHES",
    "IN",
    "LPAREN",
    "RPAREN",
    "LBRACE",
    "RBRACE",
    "COMMA",
    "EOF",
]


@dataclass
class Token:
    type: TokenType
    value: str
    pos: int


class FilterSyntaxError(ValueError):
    pass


def tokenize(expr: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    n = len(expr)

    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue

        if ch == "(":
            tokens.append(Token("LPAREN", "(", i))
            i += 1
            continue
        if ch == ")":
            tokens.append(Token("RPAREN", ")", i))
            i += 1
            continue
        if ch == "{":
            tokens.append(Token("LBRACE", "{", i))
            i += 1
            continue
        if ch == "}":
            tokens.append(Token("RBRACE", "}", i))
            i += 1
            continue
        if ch == ",":
            tokens.append(Token("COMMA", ",", i))
            i += 1
            continue

        if expr[i : i + 2] in ("&&", "||", "==", "!=", ">=", "<="):
            op = expr[i : i + 2]
            if op == "&&":
                tokens.append(Token("AND", op, i))
            elif op == "||":
                tokens.append(Token("OR", op, i))
            else:
                tokens.append(Token("OP", op, i))
            i += 2
            continue

        if ch in (">", "<"):
            tokens.append(Token("OP", ch, i))
            i += 1
            continue

        if ch == "!":
            tokens.append(Token("NOT", "!", i))
            i += 1
            continue

        if ch in ('"', "'"):
            quote = ch
            start = i
            i += 1
            buf = []
            while i < n and expr[i] != quote:
                if expr[i] == "\\" and i + 1 < n:
                    buf.append(expr[i + 1])
                    i += 2
                else:
                    buf.append(expr[i])
                    i += 1
            if i >= n:
                raise FilterSyntaxError(f"Unterminated string literal at position {start}")
            i += 1
            tokens.append(Token("STRING", "".join(buf), start))
            continue

        if ch.isalnum() or ch in (".", "_", "-", ":", "/"):
            start = i
            while i < n and (expr[i].isalnum() or expr[i] in (".", "_", "-", ":", "/")):
                i += 1
            word = expr[start:i]
            lower = word.lower()
            if lower == "and":
                tokens.append(Token("AND", word, start))
            elif lower == "or":
                tokens.append(Token("OR", word, start))
            elif lower == "not":
                tokens.append(Token("NOT", word, start))
            elif lower == "contains":
                tokens.append(Token("CONTAINS", word, start))
            elif lower == "matches":
                tokens.append(Token("MATCHES", word, start))
            elif lower == "in":
                tokens.append(Token("IN", word, start))
            elif word.isdigit() or _is_float(word):
                tokens.append(Token("NUMBER", word, start))
            else:
                tokens.append(Token("IDENT", word, start))
            continue

        raise FilterSyntaxError(f"Unexpected character '{ch}' at position {i}")

    tokens.append(Token("EOF", "", n))
    return tokens


def _is_float(s: str) -> bool:
    if s.count(".") != 1:
        return False
    a, b = s.split(".")
    return a.isdigit() and b.isdigit()
lexer
