from datetime import datetime, timedelta
import ipaddress
import re
from typing import Any, Optional
from sqlalchemy import and_, or_, not_, func, String, cast
from sqlalchemy.sql.elements import ColumnElement

from backend.models import Packet
from backend.filters.lexer import FilterSyntaxError, Token, tokenize


PROTOCOL_KEYWORDS = {
    "tcp": "TCP",
    "udp": "UDP",
    "dns": "DNS",
    "http": "HTTP",
    "tls": "TLS",
    "icmp": "ICMP",
    "icmpv6": "ICMPV6",
    "arp": "ARP",
    "ssh": "SSH",
    "ntp": "NTP",
    "dhcp": "DHCP",
}

TCP_FLAG_FIELDS = {
    "tcp.flags.syn": "SYN",
    "tcp.flags.ack": "ACK",
    "tcp.flags.fin": "FIN",
    "tcp.flags.rst": "RST",
    "tcp.flags.psh": "PSH",
    "tcp.flags.urg": "URG",
}

JSON_FIELDS = {
    "dns.qry.name": "$.dns_qry_name",
    "dns.qry.type": "$.dns_qry_type",
    "http.request.method": "$.http_method",
    "http.host": "$.http_host",
    "http.request.uri": "$.http_uri",
    "http.response.code": "$.http_status",
    "tls.handshake.extensions_server_name": "$.tls_sni",
    "tls.sni": "$.tls_sni",
    "tls.alpn": "$.tls_alpn",
    "tls.cipher_suite": "$.tls_cipher_suite",
    "tls.cert.subject": "$.tls_cert_subject",
    "ssh.banner": "$.ssh_banner",
}


class _Parser:
    def __init__(self, tokens: list[Token], capture_start_time: Optional[datetime] = None):
        self.tokens = tokens
        self.pos = 0
        self.capture_start_time = capture_start_time

    def peek(self) -> Token:
        return self.tokens[self.pos]

    def consume(self, expected_type: str | None = None) -> Token:
        tok = self.tokens[self.pos]
        if expected_type and tok.type != expected_type:
            raise FilterSyntaxError(
                f"Expected {expected_type}, got {tok.type} ('{tok.value}') at position {tok.pos}"
            )
        self.pos += 1
        return tok

    def parse(self) -> ColumnElement[bool]:
        expr = self.parse_or()
        if self.peek().type != "EOF":
            tok = self.peek()
            raise FilterSyntaxError(f"Unexpected token '{tok.value}' at position {tok.pos}")
        return expr

    def parse_or(self) -> ColumnElement[bool]:
        left = self.parse_and()
        while self.peek().type == "OR":
            self.consume("OR")
            right = self.parse_and()
            left = or_(left, right)
        return left

    def parse_and(self) -> ColumnElement[bool]:
        left = self.parse_not()
        while self.peek().type == "AND":
            self.consume("AND")
            right = self.parse_not()
            left = and_(left, right)
        return left

    def parse_not(self) -> ColumnElement[bool]:
        if self.peek().type == "NOT":
            self.consume("NOT")
            return not_(func.coalesce(self.parse_not(), 0))
        return self.parse_primary()

    def parse_primary(self) -> ColumnElement[bool]:
        tok = self.peek()
        if tok.type == "LPAREN":
            self.consume("LPAREN")
            expr = self.parse_or()
            self.consume("RPAREN")
            return expr

        if tok.type != "IDENT":
            raise FilterSyntaxError(f"Expected field or protocol at position {tok.pos}, got '{tok.value}'")

        field_tok = self.consume("IDENT")
        field_name = field_tok.value.lower()

        next_tok = self.peek()
        if next_tok.type == "IN":
            self.consume("IN")
            values = self._parse_set_literal()
            return self._build_in(field_name, values)

        if next_tok.type in ("OP", "CONTAINS", "MATCHES"):
            op_tok = self.consume()
            val_tok = self.peek()
            if val_tok.type not in ("STRING", "NUMBER", "IDENT"):
                raise FilterSyntaxError(
                    f"Expected value after '{op_tok.value}' at position {val_tok.pos}"
                )
            self.consume()
            return self._build_comparison(field_name, op_tok.value.lower(), val_tok)

        if field_name in PROTOCOL_KEYWORDS:
            proto = PROTOCOL_KEYWORDS[field_name]
            return or_(Packet.protocol == proto, func.coalesce(Packet.transport_protocol, "") == proto)

        if field_name in JSON_FIELDS:
            json_path = JSON_FIELDS[field_name]
            return func.json_extract(Packet.metadata_json, json_path).isnot(None)

        raise FilterSyntaxError(f"Unknown bare filter '{field_tok.value}' at position {field_tok.pos}")

    def _parse_set_literal(self) -> list[Token]:
        self.consume("LBRACE")
        items: list[Token] = []
        while self.peek().type != "RBRACE":
            tok = self.peek()
            if tok.type not in ("STRING", "NUMBER", "IDENT"):
                raise FilterSyntaxError(f"Expected value in set at position {tok.pos}, got '{tok.value}'")
            items.append(self.consume())
            if self.peek().type == "COMMA":
                self.consume("COMMA")
            elif self.peek().type != "RBRACE":
                raise FilterSyntaxError(f"Expected ',' or '}}' at position {self.peek().pos}")
        self.consume("RBRACE")
        if not items:
            raise FilterSyntaxError("Set literal cannot be empty")
        return items

    def _coerce_value(self, val_tok: Token, is_int: bool = False, is_float: bool = False) -> Any:
        if is_int:
            try:
                return int(val_tok.value)
            except ValueError as exc:
                raise FilterSyntaxError(
                    f"Expected integer value, got '{val_tok.value}' at position {val_tok.pos}"
                ) from exc
        if is_float:
            try:
                return float(val_tok.value)
            except ValueError as exc:
                raise FilterSyntaxError(
                    f"Expected numeric value, got '{val_tok.value}' at position {val_tok.pos}"
                ) from exc
        return val_tok.value

    def _validate_regex(self, pattern: str, pos: int) -> str:
        try:
            re.compile(pattern)
        except re.error as exc:
            raise FilterSyntaxError(f"Invalid regex '{pattern}' at position {pos}: {exc}") from exc
        return pattern

    def _compare_col(self, col: Any, op: str, value: Any, pos: int = 0) -> ColumnElement[bool]:
        if op == "==":
            return col == value
        if op == "!=":
            return col != value
        if op == ">":
            return col > value
        if op == ">=":
            return col >= value
        if op == "<":
            return col < value
        if op == "<=":
            return col <= value
        if op == "contains":
            return cast(col, String).ilike(f"%{value}%")
        if op == "matches":
            pat = self._validate_regex(str(value), pos)
            return func.regexp(pat, cast(col, String)) == 1
        raise FilterSyntaxError(f"Unsupported operator '{op}'")

    def _ip_compare(self, col: Any, op: str, val_tok: Token) -> ColumnElement[bool]:
        val = val_tok.value
        if "/" in val and op in ("==", "!="):
            try:
                ipaddress.ip_network(val, strict=False)
            except ValueError as exc:
                raise FilterSyntaxError(f"Invalid CIDR '{val}' at position {val_tok.pos}") from exc
            cond = func.cidr_match(col, val) == 1
            return not_(cond) if op == "!=" else cond
        return self._compare_col(col, op, val, val_tok.pos)

    def _build_in(self, field: str, tokens: list[Token]) -> ColumnElement[bool]:
        if field == "ip.addr":
            vals = [t.value for t in tokens]
            return or_(Packet.src_ip.in_(vals), Packet.dst_ip.in_(vals))
        if field == "ip.src":
            return Packet.src_ip.in_([t.value for t in tokens])
        if field == "ip.dst":
            return Packet.dst_ip.in_([t.value for t in tokens])
        if field in ("tcp.port", "udp.port", "port"):
            ports = [self._coerce_value(t, is_int=True) for t in tokens]
            port_cond = or_(Packet.src_port.in_(ports), Packet.dst_port.in_(ports))
            if field == "tcp.port":
                return and_(Packet.transport_protocol == "TCP", port_cond)
            if field == "udp.port":
                return and_(Packet.transport_protocol == "UDP", port_cond)
            return port_cond
        if field == "protocol":
            protos = [t.value.upper() for t in tokens]
            return or_(Packet.protocol.in_(protos), Packet.transport_protocol.in_(protos))
        raise FilterSyntaxError(f"Operator 'in' is not supported for field '{field}'")

    def _build_comparison(self, field: str, op: str, val_tok: Token) -> ColumnElement[bool]:
        if field == "ip.addr":
            if op == "!=":
                if "/" in val_tok.value:
                    return and_(
                        self._ip_compare(Packet.src_ip, "!=", val_tok),
                        self._ip_compare(Packet.dst_ip, "!=", val_tok),
                    )
                return and_(Packet.src_ip != val_tok.value, Packet.dst_ip != val_tok.value)
            return or_(
                self._ip_compare(Packet.src_ip, op, val_tok),
                self._ip_compare(Packet.dst_ip, op, val_tok),
            )

        if field == "ip.src":
            return self._ip_compare(Packet.src_ip, op, val_tok)

        if field == "ip.dst":
            return self._ip_compare(Packet.dst_ip, op, val_tok)

        if field in ("tcp.port", "udp.port", "port"):
            port_val = self._coerce_value(val_tok, is_int=True)
            if op == "!=":
                port_cond = and_(Packet.src_port != port_val, Packet.dst_port != port_val)
            else:
                port_cond = or_(
                    self._compare_col(Packet.src_port, op, port_val, val_tok.pos),
                    self._compare_col(Packet.dst_port, op, port_val, val_tok.pos),
                )
            if field == "tcp.port":
                return and_(Packet.transport_protocol == "TCP", port_cond)
            if field == "udp.port":
                return and_(Packet.transport_protocol == "UDP", port_cond)
            return port_cond

        if field in ("tcp.srcport", "udp.srcport"):
            port_val = self._coerce_value(val_tok, is_int=True)
            cond = self._compare_col(Packet.src_port, op, port_val, val_tok.pos)
            proto = "TCP" if field.startswith("tcp.") else "UDP"
            return and_(Packet.transport_protocol == proto, cond)

        if field in ("tcp.dstport", "udp.dstport"):
            port_val = self._coerce_value(val_tok, is_int=True)
            cond = self._compare_col(Packet.dst_port, op, port_val, val_tok.pos)
            proto = "TCP" if field.startswith("tcp.") else "UDP"
            return and_(Packet.transport_protocol == proto, cond)

        if field in TCP_FLAG_FIELDS:
            flag_name = TCP_FLAG_FIELDS[field]
            flag_val = self._coerce_value(val_tok, is_int=True)
            has_flag = and_(Packet.transport_protocol == "TCP", Packet.tcp_flags.ilike(f"%{flag_name}%"))
            if (op == "==" and flag_val == 1) or (op == "!=" and flag_val == 0):
                return has_flag
            return and_(
                Packet.transport_protocol == "TCP",
                or_(Packet.tcp_flags.is_(None), not_(Packet.tcp_flags.ilike(f"%{flag_name}%"))),
            )

        if field == "frame.len":
            return self._compare_col(Packet.packet_length, op, self._coerce_value(val_tok, is_int=True), val_tok.pos)

        if field == "frame.time_relative":
            if self.capture_start_time is None:
                raise FilterSyntaxError("frame.time_relative requires selecting a capture_id")
            secs = self._coerce_value(val_tok, is_float=True)
            target_ts = self.capture_start_time + timedelta(seconds=secs)
            return self._compare_col(Packet.timestamp, op, target_ts, val_tok.pos)

        if field == "protocol":
            val = val_tok.value.upper() if op not in ("matches",) else val_tok.value
            return self._compare_col(Packet.protocol, op, val, val_tok.pos)

        if field == "flow.id":
            return self._compare_col(Packet.flow_id, op, val_tok.value, val_tok.pos)

        if field == "info":
            return self._compare_col(Packet.info, op, val_tok.value, val_tok.pos)

        if field in JSON_FIELDS:
            json_path = JSON_FIELDS[field]
            col = func.json_extract(Packet.metadata_json, json_path)
            is_int = field == "http.response.code" and op in ("==", "!=", ">", ">=", "<", "<=")
            val = self._coerce_value(val_tok, is_int=is_int)
            return self._compare_col(col, op, val, val_tok.pos)

        raise FilterSyntaxError(f"Unsupported filter field '{field}'")


def parse_display_filter(
    expr: str,
    capture_start_time: Optional[datetime] = None,
) -> ColumnElement[bool]:
    tokens = tokenize(expr)
    if len(tokens) == 1 and tokens[0].type == "EOF":
        raise FilterSyntaxError("Empty filter expression")
    parser = _Parser(tokens, capture_start_time=capture_start_time)
    return parser.parse()
