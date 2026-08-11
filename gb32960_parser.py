# -*- coding: utf-8 -*-
"""
GB/T 32960.3-2016 / GB/T 32960.3-2025 电动汽车远程服务与管理系统报文解析工具

功能：
  * 解析 2016 版（帧头 0x23 0x23 = "##"）与 2025 版（帧头 0x24 0x24 = "$$"）报文；
  * 自动识别协议版本，校验 BCC 校验码；
  * 支持二进制文件、十六进制文本（含 hexdump 格式）、直接粘贴的十六进制字符串；
  * 支持一个文件/流中包含多帧（含粘包与尾部不完整数据）；
  * 输出可读文本 / JSON / JSONL / CSV 摘要；
  * 内置样例报文生成器（--gen-samples）；
  * 图形界面（--gui），可直接在 Windows 上双击运行。

仅使用 Python 标准库，无第三方依赖。

字段定义依据：
  * GB/T 32960.3-2016《电动汽车远程服务与管理系统技术规范 第3部分：通讯协议及数据格式》
  * GB/T 32960.3-2025（含标准征求意见稿全文及多家网关/测试工具的实现对照）
  * 2025 版个别字段范围按最终发布版调整：车速 0~5000（500 km/h）、
    驱动电机转速偏移量 32000 r/min、驱动电机转矩为 4 字节（偏移量 200000）。
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

VERSION = "1.0.1"


# ---------------------------------------------------------------- 常量与枚举

ENC_NAME = {
    0x01: "不加密",
    0x02: "数据经过RSA算法加密",
    0x03: "数据经过AES128位算法加密",
    0xFE: "异常",
    0xFF: "无效",
}

RESP_2016 = {
    0x01: "有效应答(成功)",
    0x02: "无效应答(错误)",
    0xFE: "命令包",
}

RESP_2025 = {
    0x01: "成功",
    0x02: "错误",
    0x03: "VIN重复",
    0xFE: "命令包",
}

CMD_2016 = {
    0x01: "车辆登入(上行)",
    0x02: "实时信息上报(上行)",
    0x03: "补发信息上报(上行)",
    0x04: "车辆登出(上行)",
    0x05: "平台登入(上行)",
    0x06: "平台登出(上行)",
    0x07: "心跳(上行)",
    0x08: "终端校时(上行)",
    0x80: "查询命令(下行)",
    0x81: "设置命令(下行)",
    0x82: "车载终端控制命令(下行)",
}

CMD_2025 = {
    0x01: "车辆登入(上行)",
    0x02: "实时信息上报(上行)",
    0x03: "补发信息上报(上行)",
    0x04: "车辆登出(上行)",
    0x05: "平台登入(上行)",
    0x06: "平台登出(上行)",
    0x07: "心跳(上行,车载终端到平台)/预留(平台间)",
    0x08: "终端校时(上行,车载终端到平台)/预留(平台间)",
    0x09: "激活(上行,车载终端到平台)",
    0x0A: "激活应答(下行,车载终端到平台)",
    0x0B: "数据单元加密密钥交换(上行/下行)",
    0x80: "查询命令(下行)",
    0x81: "设置命令(下行)",
    0x82: "车载终端控制命令(下行)",
}

VEHICLE_STATUS = {1: "启动状态", 2: "熄火", 3: "其他状态", 0xFE: "异常", 0xFF: "无效"}
CHARGING_STATUS = {1: "停车充电", 2: "行驶充电", 3: "未充电", 4: "充电完成", 0xFE: "异常", 0xFF: "无效"}
RUNNING_MODE = {1: "纯电", 2: "混动", 3: "燃油", 0xFE: "异常", 0xFF: "无效"}
DC_STATUS = {1: "工作", 2: "断开", 0xFE: "异常", 0xFF: "无效"}
MOTOR_STATUS = {1: "耗电", 2: "发电", 3: "关闭状态", 4: "准备状态", 0xFE: "异常", 0xFF: "无效"}
ENGINE_STATUS = {1: "启动", 2: "关闭"}
COORD_SYS = {1: "WGS-84", 2: "GCJ-02"}

ALARM_FLAG_2016 = {
    1: "温度差异报警", 2: "电池高温报警", 3: "车载储能装置类型过压报警",
    4: "车载储能装置类型欠压报警", 5: "SOC低报警", 6: "单体电池过压报警",
    7: "单体电池欠压报警", 8: "SOC过高报警", 9: "SOC跳变报警",
    10: "可充电储能系统不匹配报警", 11: "单体电池一致性差报警", 12: "绝缘失效报警",
    13: "DC-DC温度报警", 14: "制动系统报警", 15: "DC-DC状态报警",
    16: "驱动电机控制器温度报警",
}

ALARM_FLAG_2025 = {
    1: "温度差异报警", 2: "电池高温报警", 3: "车载储能装置类型过压报警",
    4: "车载储能装置类型欠压报警", 5: "SOC低报警", 6: "最小并联单元过压报警",
    7: "最小并联单元欠压报警", 8: "SOC过高报警", 9: "SOC跳变报警",
    10: "可充电储能系统不匹配报警", 11: "最小并联单元一致性差报警",
    12: "绝缘失效报警", 13: "DC-DC温度报警", 14: "制动系统报警",
    15: "DC-DC状态报警", 16: "驱动电机控制器温度报警", 17: "高压互锁状态报警",
    18: "驱动电机温度报警", 19: "车载储能装置类型过充报警", 20: "电机超速报警",
    21: "电机过流报警", 22: "超级电容过温报警", 23: "超级电容过压报警",
    24: "可充电储能装置热事件报警", 25: "氢气泄漏异常报警",
    26: "储氢系统压力异常报警", 27: "储氢系统温度异常报警", 28: "电堆超温报警",
}

GEAR_NAMES = {
    0: "空挡", 1: "1挡", 2: "2挡", 3: "3挡", 4: "4挡", 5: "5挡", 6: "6挡",
    7: "7挡", 8: "8挡", 9: "9挡", 10: "10挡", 11: "11挡", 12: "12挡",
    13: "倒挡(R)", 14: "自动D挡", 15: "停车P挡",
}

INFO_TYPE_2016 = {
    0x01: "整车数据", 0x02: "驱动电机数据", 0x03: "燃料电池数据",
    0x04: "发动机数据", 0x05: "车辆位置数据", 0x06: "极值数据",
    0x07: "报警数据", 0x08: "可充电储能装置电压数据",
    0x09: "可充电储能装置温度数据",
}

INFO_TYPE_2025 = {
    0x01: "整车数据", 0x02: "驱动电机数据", 0x03: "燃料电池数据",
    0x04: "发动机数据", 0x05: "车辆位置数据", 0x06: "报警数据",
    0x07: "动力蓄电池最小并联单元电压数据", 0x08: "动力蓄电池温度数据",
    0x30: "燃料电池电堆数据", 0x31: "超级电容器数据", 0x32: "超级电容器极值数据",
}


# ---------------------------------------------------------------- 基础工具

def bcc(data: bytes) -> int:
    """BCC（异或校验）。"""
    v = 0
    for b in data:
        v ^= b
    return v


def u8(buf: bytes, off: int) -> tuple[int, int]:
    return buf[off], off + 1


def u16(buf: bytes, off: int) -> tuple[int, int]:
    return int.from_bytes(buf[off:off + 2], "big"), off + 2


def u32(buf: bytes, off: int) -> tuple[int, int]:
    return int.from_bytes(buf[off:off + 4], "big"), off + 4


def take(buf: bytes, off: int, n: int) -> tuple[bytes, int]:
    return buf[off:off + n], off + n


def ascii_str(buf: bytes, off: int, n: int) -> str:
    raw = buf[off:off + n]
    return "".join(chr(c) if 32 <= c < 127 else "." for c in raw).rstrip(".")


def hex_str(buf: bytes) -> str:
    return buf.hex(" ").upper()


def bcd_or_raw(x: int) -> int:
    hi, lo = x >> 4, x & 0x0F
    return hi * 10 + lo if hi < 10 and lo < 10 else x


def parse_time(buf: bytes, off: int = 0) -> tuple[str, int]:
    """6 字节时间：年(2位)月日时分秒，兼容 BCD 与二进制表示。"""
    raw = buf[off:off + 6]
    if len(raw) < 6:
        return "(时间长度不足)", off + len(raw)
    vals = [bcd_or_raw(b) for b in raw]
    y, mo, d, h, mi, s = vals
    if (
        0 <= y <= 99 and 1 <= mo <= 12 and 1 <= d <= 31
        and 0 <= h <= 23 and 0 <= mi <= 59 and 0 <= s <= 59
    ):
        return (f"{2000 + y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}"), off + 6
    return ("时间值无效 " + raw.hex(" ").upper()), off + 6


def F(name: str, value, raw, unit: str = "", desc: str = "") -> dict:
    return {"name": name, "value": value, "raw": raw, "unit": unit, "desc": desc}


def en(val, mapping: dict):
    return mapping.get(val, f"未知(0x{val & 0xFF:02X})")


def phys_show(raw: int, scale: float = 1.0, offset: float = 0.0, unit: str = ""):
    """按 最小计量单元/偏移量 换算物理值并格式化。"""
    v = raw * scale - offset
    txt = f"{v:.3f}".rstrip("0").rstrip(".")
    if unit:
        txt += " " + unit
    return txt


def phys_raw(raw: int, offset_raw: int, scale: float = 1.0, unit: str = ""):
    """偏移量以原始数值为单位：物理值 = (raw - offset_raw) * scale。"""
    v = (raw - offset_raw) * scale
    txt = f"{v:.3f}".rstrip("0").rstrip(".")
    if unit:
        txt += " " + unit
    return txt


def hexdump(buf: bytes, base: int = 0) -> str:
    lines = []
    for i in range(0, len(buf), 16):
        chunk = buf[i:i + 16]
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08X}  {hexpart:<48}  |{ascii_part}|")
    return "\n".join(lines)


def gear_desc(b: int, version: str) -> str:
    gear = b & 0x0F
    parts = [GEAR_NAMES.get(gear, f"未知({gear})")]
    parts.append("有驱动力" if b & 0x20 else "无驱动力")
    parts.append("有制动力" if b & 0x10 else "无制动力")
    if version == "2025":
        parts.append("有效" if not (b & 0x80) else "无效")
    return "；".join(parts)


def loc_status_desc(b: int) -> str:
    parts = []
    parts.append("无效定位" if b & 0x01 else "有效定位")
    parts.append("南纬" if b & 0x02 else "北纬")
    parts.append("西经" if b & 0x04 else "东经")
    return "；".join(parts)


def alarm_flags_desc(flag: int, version: str) -> str:
    table = ALARM_FLAG_2016 if version == "2016" else ALARM_FLAG_2025
    bits = [table[i] for i in range(1, len(table) + 1) if flag & (1 << (i - 1))]
    return "；".join(bits) if bits else "无报警"


# ---------------------------------------------------------------- 帧解析

HEADER_2016 = b"##"
HEADER_2025 = b"$$"


def scan_frames(buf: bytes, force_version: str | None = None) -> list[dict]:
    """扫描流中的帧，返回帧列表（含校验失败帧与未解析数据标记）。"""
    frames: list[dict] = []
    off = 0
    n = len(buf)
    while off < n - 3:
        two = buf[off:off + 2]
        if two == HEADER_2016:
            version = "2016"
        elif two == HEADER_2025:
            version = "2025"
        else:
            off += 1
            continue
        if force_version and version != force_version:
            off += 1
            continue
        if n - off < 25:
            frames.append({
                "offset": off, "error": "帧头后数据不足(缺少完整帧头+校验码)", "version": version,
            })
            break
        cmd = buf[off + 2]
        resp = buf[off + 3]
        vin = ascii_str(buf, off + 4, 17)
        enc = buf[off + 21]
        dlen = int.from_bytes(buf[off + 22:off + 24], "big")
        total = 24 + dlen + 1
        if total < 25 or dlen > 65531:
            frames.append({
                "offset": off, "error": f"数据单元长度非法({dlen})", "version": version,
            })
            off += 2
            continue
        if n - off < total:
            frames.append({
                "offset": off, "error": f"帧不完整(还需{total - (n - off)}字节)",
                "version": version, "partial": True,
            })
            break
        data = buf[off + 24:off + 24 + dlen]
        expected_bcc = bcc(buf[off + 2:off + 24 + dlen])
        actual_bcc = buf[off + 24 + dlen]
        bcc_ok = expected_bcc == actual_bcc
        consumed = total
        trailing_0d = False
        if off + total < n and buf[off + total] == 0x0D:
            consumed += 1
            trailing_0d = True
        frame = {
            "offset": off,
            "length": consumed,
            "version": version,
            "header": {
                "start": two.hex(" ").upper(),
                "command": cmd,
                "command_name": (CMD_2016 if version == "2016" else CMD_2025).get(
                    cmd, f"预留/自定义(0x{cmd:02X})"
                ),
                "response": resp,
                "response_name": (RESP_2016 if version == "2016" else RESP_2025).get(
                    resp, f"未知(0x{resp:02X})"
                ),
                "vin": vin,
                "encrypt": enc,
                "encrypt_name": ENC_NAME.get(enc, f"预留/自定义(0x{enc:02X})"),
                "data_length": dlen,
            },
            "bcc": {"expected": expected_bcc, "actual": actual_bcc, "ok": bcc_ok},
            "trailing_0d": trailing_0d,
            "data_raw": data.hex(" ").upper(),
            "data": None,
        }
        if bcc_ok:
            try:
                frame["data"] = decode_data_unit(version, cmd, resp, data)
            except Exception as exc:  # 解析出错时保留原始数据
                frame["data"] = None
                frame["data_error"] = f"{type(exc).__name__}: {exc}"
        else:
            frame["data"] = None
            frame["data_error"] = "校验码不一致，未对数据单元解码"
        frames.append(frame)
        off += consumed
    return frames


# ---------------------------------------------------------------- 数据单元解码

def decode_data_unit(version: str, cmd: int, resp: int, data: bytes) -> list[dict]:
    if version == "2016":
        return _decode_2016(cmd, resp, data)
    return _decode_2025(cmd, resp, data)


def _decode_2016(cmd: int, resp: int, data: bytes) -> list[dict]:
    if cmd in (0x01,):
        return _dec_2016_vehicle_login(data)
    if cmd in (0x02, 0x03):
        return _dec_2016_realtime(data)
    if cmd == 0x04:
        return _dec_time_seq("车辆登出", data)
    if cmd == 0x05:
        return _dec_2016_platform_login(data)
    if cmd == 0x06:
        return _dec_time_seq("平台登出", data)
    if cmd == 0x07:
        return _dec_empty_or_heartbeat(data)
    if cmd == 0x08:
        return _dec_empty_or_timesync(data)
    if cmd == 0x80:
        return _dec_param_query(data, resp)
    if cmd == 0x81:
        return _dec_param_set(data)
    if cmd == 0x82:
        return _dec_terminal_control(data)
    return _dec_raw("暂不支持该命令的数据单元，按原始字节显示", data)


def _decode_2025(cmd: int, resp: int, data: bytes) -> list[dict]:
    if cmd in (0x01,):
        return _dec_2025_vehicle_login(data)
    if cmd in (0x02, 0x03):
        return _dec_2025_realtime(data)
    if cmd == 0x04:
        return _dec_time_seq("车辆登出", data)
    if cmd == 0x05:
        return _dec_2025_platform_login(data)
    if cmd == 0x06:
        return _dec_time_seq("平台登出", data)
    if cmd == 0x07:
        return _dec_empty_or_heartbeat(data)
    if cmd == 0x08:
        return _dec_empty_or_timesync(data)
    if cmd == 0x09:
        return _dec_2025_activation(data)
    if cmd == 0x0A:
        fields = []
        if len(data) >= 2:
            st, off = u8(data, 0)
            info, _ = u8(data, off)
            fields.append(F("激活状态", en(st, {1: "激活成功", 2: "激活失败", 0xFE: "异常", 0xFF: "无效"}), f"0x{st:02X}"))
            fields.append(F("信息", en(info, {0: "激活成功", 1: "芯片已激活", 2: "VIN重复", 0xFE: "异常", 0xFF: "无效"}), f"0x{info:02X}"))
            if len(data) > 2:
                fields.append(F("剩余数据(原始)", data[2:].hex(" ").upper(), data[2:].hex(" ").upper()))
        else:
            fields = _dec_raw("激活应答数据长度不足", data)
        return fields
    if cmd == 0x0B:
        return _dec_raw("数据单元加密密钥交换(密钥协商/时间控制字段未展开，按原始字节显示)", data)
    if cmd == 0x80:
        return _dec_param_query(data, resp)
    if cmd == 0x81:
        return _dec_param_set(data)
    if cmd == 0x82:
        return _dec_terminal_control(data)
    return _dec_raw("暂不支持该命令的数据单元，按原始字节显示", data)


def _dec_time_seq(label: str, data: bytes) -> list[dict]:
    fields = []
    if len(data) >= 8:
        t, off = parse_time(data, 0)
        seq, _ = u16(data, off)
        fields.append(F(f"{label}时间", t, data[0:6].hex(" ").upper()))
        fields.append(F(f"{label}流水号", seq, data[6:8].hex(" ").upper()))
        if len(data) > 8:
            fields.append(F("剩余数据(原始)", data[8:].hex(" ").upper(), data[8:].hex(" ").upper()))
    else:
        fields = _dec_raw(f"{label}数据长度不足", data)
    return fields


def _dec_empty_or_heartbeat(data: bytes) -> list[dict]:
    if not data:
        return [F("心跳", "数据单元为空", "")]  # 2016/2025 心跳数据单元为空
    if len(data) == 8:  # 兼容部分终端实现：时间+流水号
        t, off = parse_time(data, 0)
        seq, _ = u16(data, off)
        return [
            F("心跳时间(兼容解析)", t, data[0:6].hex(" ").upper()),
            F("心跳流水号(兼容解析)", seq, data[6:8].hex(" ").upper()),
        ]
    return _dec_raw("心跳数据单元应为空（此处存在多余字节）", data)


def _dec_empty_or_timesync(data: bytes) -> list[dict]:
    if not data:
        return [F("终端校时", "数据单元为空", "")]
    if len(data) == 6:
        t, _ = parse_time(data, 0)
        return [F("校时时间(兼容解析)", t, data.hex(" ").upper())]
    return _dec_raw("终端校时数据单元应为空（此处存在多余字节）", data)


def _dec_2016_vehicle_login(data: bytes) -> list[dict]:
    fields = []
    off = 0
    if len(data) < 30:
        return _dec_raw("车辆登入数据长度不足", data)
    t, off = parse_time(data, off)
    fields.append(F("数据采集时间", t, data[0:6].hex(" ").upper()))
    seq, off = u16(data, off)
    fields.append(F("登入流水号", seq, data[6:8].hex(" ").upper()))
    iccid, off = take(data, off, 20)
    fields.append(F("ICCID", ascii_str(iccid, 0, 20), iccid.hex(" ").upper(), desc="SIM卡ICCID号(20位)"))
    n, off = u8(data, off)
    fields.append(F("可充电储能子系统数", n, f"0x{n:02X}", desc="有效值0~250"))
    m, off = u8(data, off)
    fields.append(F("可充电储能系统编码长度", m, f"0x{m:02X}", desc="有效值0~50"))
    enc_raw, _ = take(data, off, n * m)
    fields.append(F("可充电储能系统编码", ascii_str(enc_raw, 0, len(enc_raw)), enc_raw.hex(" ").upper()))
    if off + n * m < len(data):
        fields.append(F("剩余数据(原始)", data[off + n * m:].hex(" ").upper(), data[off + n * m:].hex(" ").upper()))
    return fields


def _dec_2025_vehicle_login(data: bytes) -> list[dict]:
    fields = []
    if len(data) < 30:
        return _dec_raw("车辆登入数据长度不足", data)
    off = 0
    t, off = parse_time(data, off)
    fields.append(F("数据采集时间", t, data[0:6].hex(" ").upper()))
    seq, off = u16(data, off)
    fields.append(F("登入流水号", seq, data[6:8].hex(" ").upper()))
    iccid, off = take(data, off, 20)
    fields.append(F("ICCID", ascii_str(iccid, 0, 20), iccid.hex(" ").upper()))
    bms_n, off = u8(data, off)
    fields.append(F("电池管理系统数", bms_n, f"0x{bms_n:02X}", desc="有效值0~20"))
    counts_raw, off = take(data, off, bms_n)
    counts = list(counts_raw)
    fields.append(F("电池管理系统对应动力蓄电池包个数", counts, counts_raw.hex(" ").upper()))
    total_packs = sum(counts)
    enc_raw, _ = take(data, off, total_packs * 24)
    enc_list = [ascii_str(enc_raw, i * 24, 24) for i in range(total_packs)]
    fields.append(F("动力蓄电池包编码(24位/个)", enc_list, enc_raw.hex(" ").upper(), desc="按GB/T34014"))
    if off + total_packs * 24 < len(data):
        fields.append(F("剩余数据(原始)", data[off + total_packs * 24:].hex(" ").upper(), data[off + total_packs * 24:].hex(" ").upper()))
    return fields


def _dec_2016_platform_login(data: bytes) -> list[dict]:
    fields = []
    off = 0
    if len(data) < 25:
        return _dec_raw("平台登入数据长度不足", data)
    t, off = parse_time(data, off)
    fields.append(F("平台登入时间", t, data[0:6].hex(" ").upper()))
    seq, off = u16(data, off)
    fields.append(F("登入流水号", seq, data[6:8].hex(" ").upper()))
    if len(data) == 25:  # 2016：用户名8 + 密码8 + 加密规则1
        user, off = take(data, off, 8)
        pwd, off = take(data, off, 8)
        rule, _ = u8(data, off)
        fields.append(F("平台用户名", ascii_str(user, 0, 8), user.hex(" ").upper()))
        fields.append(F("平台密码", ascii_str(pwd, 0, 8), pwd.hex(" ").upper()))
        fields.append(F("加密规则", en(rule, ENC_NAME), f"0x{rule:02X}"))
    elif len(data) == 41:  # 兼容2025格式
        user, off = take(data, off, 12)
        pwd, off = take(data, off, 20)
        rule, _ = u8(data, off)
        fields.append(F("平台用户名(12字节)", ascii_str(user, 0, 12), user.hex(" ").upper()))
        fields.append(F("平台密码(20字节)", ascii_str(pwd, 0, 20), pwd.hex(" ").upper()))
        fields.append(F("加密规则", en(rule, ENC_NAME), f"0x{rule:02X}"))
    else:
        fields.append(F("剩余数据(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
    return fields


def _dec_2025_platform_login(data: bytes) -> list[dict]:
    fields = []
    off = 0
    if len(data) < 41:
        return _dec_raw("平台登入数据长度不足(2025版为41字节)", data)
    t, off = parse_time(data, off)
    fields.append(F("平台登入时间", t, data[0:6].hex(" ").upper()))
    seq, off = u16(data, off)
    fields.append(F("登入流水号", seq, data[6:8].hex(" ").upper()))
    if len(data) == 41:
        user, off = take(data, off, 12)
        pwd, off = take(data, off, 20)
        rule, _ = u8(data, off)
        fields.append(F("平台用户名", ascii_str(user, 0, 12), user.hex(" ").upper()))
        fields.append(F("平台密码", ascii_str(pwd, 0, 20), pwd.hex(" ").upper()))
        fields.append(F("加密规则", en(rule, ENC_NAME), f"0x{rule:02X}"))
    else:
        fields.append(F("剩余数据(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
    return fields


def _dec_2025_activation(data: bytes) -> list[dict]:
    fields = []
    if len(data) < 6 + 16 + 64 + 17:
        return _dec_raw("激活信息数据长度不足(2025版激活信息)", data)
    off = 0
    t, off = parse_time(data, off)
    fields.append(F("数据采集时间", t, data[0:6].hex(" ").upper()))
    chip, off = take(data, off, 16)
    fields.append(F("芯片ID", ascii_str(chip, 0, 16), chip.hex(" ").upper()))
    pub, off = take(data, off, 64)
    fields.append(F("公钥", ascii_str(pub, 0, 64), pub.hex(" ").upper()))
    vin, off = take(data, off, 17)
    fields.append(F("VIN", ascii_str(vin, 0, 17), vin.hex(" ").upper()))
    if off < len(data):
        sig = _dec_signature(data[off:])
        fields.extend(sig)
    return fields


def _dec_param_query(data: bytes, resp: int) -> list[dict]:
    fields = []
    off = 0
    if len(data) < 7:
        return _dec_raw("参数查询数据长度不足", data)
    t, off = parse_time(data, off)
    fields.append(F("参数查询时间", t, data[0:6].hex(" ").upper()))
    total, off = u8(data, off)
    fields.append(F("参数总数", total, f"0x{total:02X}"))
    if resp != 0xFE and len(data) > off:  # 应答包：参数ID+参数值
        ids_raw = data[off:]
        fields.append(F("参数项列表(原始)", ids_raw.hex(" ").upper(), ids_raw.hex(" ").upper()))
    elif len(data) >= off + total:
        ids_raw, _ = take(data, off, total)
        fields.append(F("参数ID列表", list(ids_raw), ids_raw.hex(" ").upper()))
        if off + total < len(data):
            fields.append(F("剩余数据(原始)", data[off + total:].hex(" ").upper(), data[off + total:].hex(" ").upper()))
    else:
        fields.append(F("剩余数据(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
    return fields


def _dec_param_set(data: bytes) -> list[dict]:
    fields = []
    off = 0
    if len(data) < 7:
        return _dec_raw("参数设置数据长度不足", data)
    t, off = parse_time(data, off)
    fields.append(F("参数设置时间", t, data[0:6].hex(" ").upper()))
    total, off = u8(data, off)
    fields.append(F("参数总数", total, f"0x{total:02X}"))
    if len(data) > off:
        fields.append(F("参数项列表(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
    return fields


def _dec_terminal_control(data: bytes) -> list[dict]:
    fields = []
    off = 0
    if len(data) < 7:
        return _dec_raw("终端控制数据长度不足", data)
    t, off = parse_time(data, off)
    fields.append(F("时间", t, data[0:6].hex(" ").upper()))
    cid, off = u8(data, off)
    fields.append(F("命令ID", en(cid, {1: "远程升级", 2: "车载终端关机", 3: "车载终端复位", 4: "恢复出厂设置", 5: "断开数据通信链路", 6: "车载终端报警/预警", 7: "开启抽样监测链路"}), f"0x{cid:02X}"))
    if len(data) > off:
        fields.append(F("命令参数(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
    return fields


def _dec_raw(label: str, data: bytes) -> list[dict]:
    return [F(label, data.hex(" ").upper(), data.hex(" ").upper())]


def _dec_signature(data: bytes) -> list[dict]:
    fields = []
    off = 0
    if len(data) < 3:
        fields.append(F("签名信息(原始)", data.hex(" ").upper(), data.hex(" ").upper()))
        return fields
    rlen, off = u8(data, off)
    r, off = take(data, off, rlen)
    slen, off = u8(data, off)
    s, off = take(data, off, slen)
    fields.append(F("签名R值长度", rlen, f"0x{rlen:02X}"))
    fields.append(F("签名R值", r.hex(" ").upper(), r.hex(" ").upper()))
    fields.append(F("签名S值长度", slen, f"0x{slen:02X}"))
    fields.append(F("签名S值", s.hex(" ").upper(), s.hex(" ").upper()))
    if off < len(data):
        fields.append(F("签名后剩余数据(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
    return fields


def _try_signature(tail: bytes):
    """若尾部字节恰好构成 2025 版数字签名（R长度+R+S长度+S）则返回字段，否则返回 None。"""
    if len(tail) < 3:
        return None
    rlen = tail[0]
    if rlen == 0 or 1 + rlen + 1 > len(tail):
        return None
    slen = tail[1 + rlen]
    if slen == 0 or 1 + rlen + 1 + slen != len(tail):
        return None
    return _dec_signature(tail)


def _dec_2016_realtime(data: bytes) -> list[dict]:
    fields = []
    off = 0
    t, off = parse_time(data, off)
    fields.append(F("上报时间", t, data[0:6].hex(" ").upper()))
    idx = 0
    while off < len(data):
        itype, off = u8(data, off)
        idx += 1
        if itype in (0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09):
            consumed, sub = _dec_2016_info(itype, data[off:])
            fields.append(F(f"信息[{idx}] 类型0x{itype:02X} {INFO_TYPE_2016[itype]}", "", f"0x{itype:02X}"))
            fields.extend(sub)
            off += consumed
        elif 0x80 <= itype <= 0xFE:  # 用户自定义数据：长度WORD + 数据
            if len(data) - off >= 2:
                clen, off2 = u16(data, off)
                raw, off2 = take(data, off2, clen)
                fields.append(F(f"信息[{idx}] 类型0x{itype:02X} 用户自定义数据", raw.hex(" ").upper(), raw.hex(" ").upper()))
                off = off2
            else:
                fields.append(F(f"信息[{idx}] 类型0x{itype:02X} 自定义数据(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
                off = len(data)
        else:
            fields.append(F(f"信息[{idx}] 类型0x{itype:02X} 预留/未知(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
            off = len(data)
    return fields


def _dec_2016_info(itype: int, data: bytes) -> tuple[int, list[dict]]:
    if itype == 0x01:
        return _inf_2016_vehicle(data)
    if itype == 0x02:
        return _inf_2016_motor(data)
    if itype == 0x03:
        return _inf_2016_fuel_cell(data)
    if itype == 0x04:
        return _inf_2016_engine(data)
    if itype == 0x05:
        return _inf_location(data, "2016")
    if itype == 0x06:
        return _inf_2016_extreme(data)
    if itype == 0x07:
        return _inf_2016_alarm(data)
    if itype == 0x08:
        return _inf_2016_battery_voltage(data)
    if itype == 0x09:
        return _inf_2016_battery_temp(data)
    return 0, [F("未知信息类型", hex_str(data), hex_str(data))]


def _inf_2016_vehicle(data: bytes) -> tuple[int, list[dict]]:
    need = 20
    if len(data) < need:
        return 0, [F("整车数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    st, off = u8(data, off); fs.append(F("车辆状态", en(st, VEHICLE_STATUS), f"0x{st:02X}"))
    ch, off = u8(data, off); fs.append(F("充电状态", en(ch, CHARGING_STATUS), f"0x{ch:02X}"))
    mo, off = u8(data, off); fs.append(F("运行模式", en(mo, RUNNING_MODE), f"0x{mo:02X}"))
    sp, off = u16(data, off); fs.append(F("车速", phys_show(sp, 0.1, 0, "km/h"), f"0x{sp:04X}", desc="原始值0~2200"))
    ml, off = u32(data, off); fs.append(F("累计里程", phys_show(ml, 0.1, 0, "km"), f"0x{ml:08X}"))
    vo, off = u16(data, off); fs.append(F("总电压", phys_show(vo, 0.1, 0, "V"), f"0x{vo:04X}"))
    cu, off = u16(data, off); fs.append(F("总电流", phys_show(cu, 0.1, 1000, "A"), f"0x{cu:04X}", desc="偏移量1000A"))
    soc, off = u8(data, off); fs.append(F("SOC", f"{soc}%", f"0x{soc:02X}"))
    dc, off = u8(data, off); fs.append(F("DC-DC状态", en(dc, DC_STATUS), f"0x{dc:02X}"))
    ge, off = u8(data, off); fs.append(F("挡位", gear_desc(ge, "2016"), f"0x{ge:02X}"))
    rs, off = u16(data, off); fs.append(F("绝缘电阻", phys_show(rs, 1, 0, "kΩ"), f"0x{rs:04X}"))
    ap, off = u8(data, off); fs.append(F("加速踏板行程值", f"{ap}%", f"0x{ap:02X}"))
    bp, off = u8(data, off)
    bp_txt = {0: "制动关", 101: "制动有效(无行程值)"}.get(bp, f"{bp}%")
    fs.append(F("制动踏板状态", bp_txt, f"0x{bp:02X}"))
    return need, fs


def _inf_2016_motor(data: bytes) -> tuple[int, list[dict]]:
    if not data:
        return 0, [F("驱动电机数据长度不足", "", "")]
    count, off = u8(data, 0)
    per = 12
    if len(data) < 1 + count * per:
        return 0, [F("驱动电机数据长度不足", hex_str(data), hex_str(data))]
    fs = [F("驱动电机个数", count, f"0x{count:02X}")]
    for i in range(count):
        base = off + i * per
        no = data[base]
        st = data[base + 1]
        ct = data[base + 2]
        sp = int.from_bytes(data[base + 3:base + 5], "big")
        tq = int.from_bytes(data[base + 5:base + 7], "big")
        mt = data[base + 7]
        iv = int.from_bytes(data[base + 8:base + 10], "big")
        dc = int.from_bytes(data[base + 10:base + 12], "big")
        fs.append(F(f"电机[{i+1}] 序号", no, f"0x{no:02X}"))
        fs.append(F(f"电机[{i+1}] 状态", en(st, MOTOR_STATUS), f"0x{st:02X}"))
        fs.append(F(f"电机[{i+1}] 控制器温度", phys_show(ct, 1, 40, "℃"), f"0x{ct:02X}"))
        fs.append(F(f"电机[{i+1}] 转速", phys_raw(sp, 20000, 1, "r/min"), f"0x{sp:04X}", desc="偏移量20000"))
        fs.append(F(f"电机[{i+1}] 转矩", phys_raw(tq, 20000, 0.1, "N·m"), f"0x{tq:04X}", desc="偏移量20000,最小计量单元0.1N·m"))
        fs.append(F(f"电机[{i+1}] 温度", phys_show(mt, 1, 40, "℃"), f"0x{mt:02X}"))
        fs.append(F(f"电机[{i+1}] 控制器输入电压", phys_show(iv, 0.1, 0, "V"), f"0x{iv:04X}"))
        fs.append(F(f"电机[{i+1}] 控制器直流母线电流", phys_show(dc, 0.1, 1000, "A"), f"0x{dc:04X}", desc="偏移量1000A"))
    return 1 + count * per, fs


def _inf_2016_fuel_cell(data: bytes) -> tuple[int, list[dict]]:
    if len(data) < 18:
        return 0, [F("燃料电池数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    vo, off = u16(data, off); fs.append(F("燃料电池电压", phys_show(vo, 0.1, 0, "V"), f"0x{vo:04X}"))
    cu, off = u16(data, off); fs.append(F("燃料电池电流", phys_show(cu, 0.1, 0, "A"), f"0x{cu:04X}"))
    fc, off = u16(data, off); fs.append(F("燃料消耗率", phys_show(fc, 0.01, 0, "kg/100km"), f"0x{fc:04X}"))
    pn, off = u16(data, off); fs.append(F("燃料电池探针总数", pn, f"0x{pn:04X}"))
    if len(data) < off + pn:
        return 0, [F("燃料电池数据长度不足", hex_str(data), hex_str(data))]
    temps_raw, off = take(data, off, pn)
    temps = [phys_show(b, 1, 40, "℃") for b in temps_raw]
    fs.append(F("燃料电池每探针温度值", temps, temps_raw.hex(" ").upper()))
    if len(data) < off + 10:
        return 0, [F("燃料电池数据长度不足(氢系统部分)", hex_str(data), hex_str(data))]
    ht, off = u16(data, off); fs.append(F("氢系统最高温度", phys_show(ht, 0.1, 40, "℃"), f"0x{ht:04X}"))
    hp, off = u8(data, off); fs.append(F("氢系统最高温度探针代号", hp, f"0x{hp:02X}"))
    hc, off = u16(data, off); fs.append(F("氢气最高浓度", phys_show(hc, 1, 0, "mg/kg"), f"0x{hc:04X}"))
    cs, off = u8(data, off); fs.append(F("氢气最高浓度传感器代号", cs, f"0x{cs:02X}"))
    pr, off = u16(data, off); fs.append(F("氢气最高压力", phys_show(pr, 0.1, 0, "MPa"), f"0x{pr:04X}"))
    ps, off = u8(data, off); fs.append(F("氢气最高压力传感器代号", ps, f"0x{ps:02X}"))
    dc, off = u8(data, off); fs.append(F("高压DC/DC状态", en(dc, DC_STATUS), f"0x{dc:02X}"))
    return off, fs


def _inf_2016_engine(data: bytes) -> tuple[int, list[dict]]:
    if len(data) < 5:
        return 0, [F("发动机数据长度不足", hex_str(data), hex_str(data))]
    st, off = u8(data, 0)
    cs, off = u16(data, off)
    fc, _ = u16(data, off)
    return 5, [
        F("发动机状态", en(st, ENGINE_STATUS), f"0x{st:02X}"),
        F("曲轴转速", phys_show(cs, 1, 0, "r/min"), f"0x{cs:04X}"),
        F("燃料消耗率", phys_show(fc, 0.01, 0, "L/100km"), f"0x{fc:04X}"),
    ]


def _inf_location(data: bytes, version: str) -> tuple[int, list[dict]]:
    if len(data) < 9:
        return 0, [F("车辆位置数据长度不足", hex_str(data), hex_str(data))]
    st, off = u8(data, 0)
    fs = [F("定位状态", loc_status_desc(st), f"0x{st:02X}")]
    if version == "2025":
        if len(data) < 10:
            return 0, [F("车辆位置数据长度不足", hex_str(data), hex_str(data))]
        cs, off = u8(data, off)
        fs.append(F("坐标系", en(cs, COORD_SYS), f"0x{cs:02X}"))
    lon, off = u32(data, off)
    lat, off = u32(data, off)
    fs.append(F("经度", phys_show(lon, 1e-6, 0, "°"), f"0x{lon:08X}"))
    fs.append(F("纬度", phys_show(lat, 1e-6, 0, "°"), f"0x{lat:08X}"))
    return off, fs


def _inf_2016_extreme(data: bytes) -> tuple[int, list[dict]]:
    need = 14
    if len(data) < need:
        return 0, [F("极值数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    a, off = u8(data, off); fs.append(F("最高电压电池子系统号", a, f"0x{a:02X}"))
    b, off = u8(data, off); fs.append(F("最高电压电池单体代号", b, f"0x{b:02X}"))
    c, off = u16(data, off); fs.append(F("电池单体电压最高值", phys_show(c, 0.001, 0, "V"), f"0x{c:04X}"))
    d, off = u8(data, off); fs.append(F("最低电压电池子系统号", d, f"0x{d:02X}"))
    e, off = u8(data, off); fs.append(F("最低电压电池单体代号", e, f"0x{e:02X}"))
    g, off = u16(data, off); fs.append(F("电池单体电压最低值", phys_show(g, 0.001, 0, "V"), f"0x{g:04X}"))
    h, off = u8(data, off); fs.append(F("最高温度子系统号", h, f"0x{h:02X}"))
    i, off = u8(data, off); fs.append(F("最高温度探针序号", i, f"0x{i:02X}"))
    j, off = u8(data, off); fs.append(F("最高温度值", phys_show(j, 1, 40, "℃"), f"0x{j:02X}"))
    k, off = u8(data, off); fs.append(F("最低温度子系统号", k, f"0x{k:02X}"))
    l, off = u8(data, off); fs.append(F("最低温度探针序号", l, f"0x{l:02X}"))
    m, _ = u8(data, off); fs.append(F("最低温度值", phys_show(m, 1, 40, "℃"), f"0x{m:02X}"))
    return need, fs


def _inf_2016_alarm(data: bytes) -> tuple[int, list[dict]]:
    if len(data) < 4:
        return 0, [F("报警数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    lv, off = u8(data, off)
    lv_txt = {0: "无故障", 1: "1级故障", 2: "2级故障", 3: "3级故障"}.get(lv, en(lv, {0xFE: "异常", 0xFF: "无效"}))
    fs.append(F("最高报警等级", lv_txt, f"0x{lv:02X}"))
    gf, off = u16(data, off)
    fs.append(F("通用报警标志", f"0x{gf:04X} ({alarm_flags_desc(gf, '2016')})", f"0x{gf:04X}"))
    for label, code_len in (("可充电储能装置", 2), ("驱动电机", 2), ("发动机", 2), ("其他", 2)):
        cnt, off = u8(data, off)
        fs.append(F(f"{label}故障总数", cnt, f"0x{cnt:02X}"))
        if len(data) < off + cnt * code_len:
            return 0, [F("报警数据长度不足", hex_str(data), hex_str(data))]
        codes_raw, off = take(data, off, cnt * code_len)
        codes = [codes_raw[i:i + code_len].hex(" ").upper() for i in range(0, len(codes_raw), code_len)]
        fs.append(F(f"{label}故障代码列表", codes, codes_raw.hex(" ").upper()))
    return off, fs


def _inf_2016_battery_voltage(data: bytes) -> tuple[int, list[dict]]:
    if not data:
        return 0, [F("可充电储能装置电压数据长度不足", "", "")]
    cnt, off = u8(data, 0)
    fs = [F("可充电储能子系统个数", cnt, f"0x{cnt:02X}")]
    for i in range(cnt):
        if len(data) < off + 11:
            return 0, [F("可充电储能装置电压数据长度不足", hex_str(data), hex_str(data))]
        no, off = u8(data, off)
        vo, off = u16(data, off)
        cu, off = u16(data, off)
        total, off = u16(data, off)
        start, off = u16(data, off)
        fcnt, off = u16(data, off)
        fs.append(F(f"子系统[{i+1}] 子系统号", no, f"0x{no:02X}"))
        fs.append(F(f"子系统[{i+1}] 可充电储能装置电压", phys_show(vo, 0.1, 0, "V"), f"0x{vo:04X}"))
        fs.append(F(f"子系统[{i+1}] 可充电储能装置电流", phys_show(cu, 0.1, 1000, "A"), f"0x{cu:04X}"))
        fs.append(F(f"子系统[{i+1}] 单体电池总数", total, f"0x{total:04X}"))
        fs.append(F(f"子系统[{i+1}] 本帧起始电池序号", start, f"0x{start:04X}"))
        fs.append(F(f"子系统[{i+1}] 本帧单体电池总数", fcnt, f"0x{fcnt:04X}"))
        if len(data) < off + fcnt * 2:
            return 0, [F("可充电储能装置电压数据长度不足", hex_str(data), hex_str(data))]
        cells_raw, off = take(data, off, fcnt * 2)
        cells = [phys_show(int.from_bytes(cells_raw[j:j + 2], "big"), 0.001, 0, "V") for j in range(0, len(cells_raw), 2)]
        fs.append(F(f"子系统[{i+1}] 单体电池电压", cells, cells_raw.hex(" ").upper()))
    return off, fs


def _inf_2016_battery_temp(data: bytes) -> tuple[int, list[dict]]:
    if not data:
        return 0, [F("可充电储能装置温度数据长度不足", "", "")]
    cnt, off = u8(data, 0)
    fs = [F("可充电储能子系统个数", cnt, f"0x{cnt:02X}")]
    for i in range(cnt):
        if len(data) < off + 3:
            return 0, [F("可充电储能装置温度数据长度不足", hex_str(data), hex_str(data))]
        no, off = u8(data, off)
        pn, off = u16(data, off)
        fs.append(F(f"子系统[{i+1}] 子系统号", no, f"0x{no:02X}"))
        fs.append(F(f"子系统[{i+1}] 探针个数", pn, f"0x{pn:04X}"))
        if len(data) < off + pn:
            return 0, [F("可充电储能装置温度数据长度不足", hex_str(data), hex_str(data))]
        temps_raw, off = take(data, off, pn)
        temps = [phys_show(b, 1, 40, "℃") for b in temps_raw]
        fs.append(F(f"子系统[{i+1}] 各温度探针温度值", temps, temps_raw.hex(" ").upper()))
    return off, fs


def _dec_2025_realtime(data: bytes) -> list[dict]:
    fields = []
    off = 0
    t, off = parse_time(data, off)
    fields.append(F("数据采集时间", t, data[0:6].hex(" ").upper()))
    idx = 0
    while off < len(data):
        # 2025 版：信息体之后为数字签名（R长度+R+S长度+S），恰好占满剩余字节时按签名解析
        sig_fields = _try_signature(data[off:])
        if sig_fields is not None:
            fields.append(F("签名信息", "", ""))
            fields.extend(sig_fields)
            break
        itype, off = u8(data, off)
        idx += 1
        if itype in INFO_TYPE_2025:
            consumed, sub = _dec_2025_info(itype, data[off:])
            fields.append(F(f"信息[{idx}] 类型0x{itype:02X} {INFO_TYPE_2025[itype]}", "", f"0x{itype:02X}"))
            fields.extend(sub)
            off += consumed
        elif 0x09 <= itype <= 0x2F or 0x80 <= itype <= 0xFE:
            if len(data) - off >= 2:
                clen, off2 = u16(data, off)
                raw, off2 = take(data, off2, clen)
                fields.append(F(f"信息[{idx}] 类型0x{itype:02X} 自定义数据", raw.hex(" ").upper(), raw.hex(" ").upper()))
                off = off2
            else:
                fields.append(F(f"信息[{idx}] 类型0x{itype:02X} 自定义数据(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
                off = len(data)
        else:
            fields.append(F(f"信息[{idx}] 类型0x{itype:02X} 预留(原始)", data[off:].hex(" ").upper(), data[off:].hex(" ").upper()))
            off = len(data)
    return fields


def _dec_2025_info(itype: int, data: bytes) -> tuple[int, list[dict]]:
    if itype == 0x01:
        return _inf_2025_vehicle(data)
    if itype == 0x02:
        return _inf_2025_motor(data)
    if itype == 0x03:
        return _inf_2025_fuel_cell(data)
    if itype == 0x04:
        return _inf_2025_engine(data)
    if itype == 0x05:
        return _inf_location(data, "2025")
    if itype == 0x06:
        return _inf_2025_alarm(data)
    if itype == 0x07:
        return _inf_2025_battery_voltage(data)
    if itype == 0x08:
        return _inf_2025_battery_temp(data)
    if itype == 0x30:
        return _inf_2025_fuel_cell_stack(data)
    if itype == 0x31:
        return _inf_2025_supercap(data)
    if itype == 0x32:
        return _inf_2025_supercap_extreme(data)
    return 0, [F("未知信息类型", hex_str(data), hex_str(data))]


def _inf_2025_vehicle(data: bytes) -> tuple[int, list[dict]]:
    need = 18
    if len(data) < need:
        return 0, [F("整车数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    st, off = u8(data, off); fs.append(F("车辆状态", en(st, VEHICLE_STATUS), f"0x{st:02X}"))
    ch, off = u8(data, off); fs.append(F("充电状态", en(ch, CHARGING_STATUS), f"0x{ch:02X}"))
    mo, off = u8(data, off); fs.append(F("运行模式", en(mo, RUNNING_MODE), f"0x{mo:02X}"))
    sp, off = u16(data, off); fs.append(F("车速", phys_show(sp, 0.1, 0, "km/h"), f"0x{sp:04X}", desc="原始值0~5000(500km/h)"))
    ml, off = u32(data, off); fs.append(F("累计里程", phys_show(ml, 0.1, 0, "km"), f"0x{ml:08X}"))
    vo, off = u16(data, off); fs.append(F("总电压", phys_show(vo, 0.1, 0, "V"), f"0x{vo:04X}", desc="原始值0~60000(6000V)"))
    cu, off = u16(data, off); fs.append(F("总电流", phys_show(cu, 0.1, 3000, "A"), f"0x{cu:04X}", desc="偏移量3000A"))
    soc, off = u8(data, off); fs.append(F("SOC", f"{soc}%", f"0x{soc:02X}"))
    dc, off = u8(data, off); fs.append(F("DC-DC状态", en(dc, DC_STATUS), f"0x{dc:02X}"))
    ge, off = u8(data, off); fs.append(F("挡位", gear_desc(ge, "2025"), f"0x{ge:02X}"))
    rs, _ = u16(data, off); fs.append(F("高压对地绝缘电阻", phys_show(rs, 1, 0, "kΩ"), f"0x{rs:04X}"))
    return need, fs


def _inf_2025_motor(data: bytes) -> tuple[int, list[dict]]:
    if not data:
        return 0, [F("驱动电机数据长度不足", "", "")]
    count, off = u8(data, 0)
    per = 10
    if len(data) < 1 + count * per:
        return 0, [F("驱动电机数据长度不足", hex_str(data), hex_str(data))]
    fs = [F("驱动电机个数", count, f"0x{count:02X}")]
    for i in range(count):
        base = off + i * per
        no = data[base]
        st = data[base + 1]
        ct = data[base + 2]
        sp = int.from_bytes(data[base + 3:base + 5], "big")
        tq = int.from_bytes(data[base + 5:base + 9], "big")
        mt = data[base + 9]
        fs.append(F(f"电机[{i+1}] 序号", no, f"0x{no:02X}"))
        fs.append(F(f"电机[{i+1}] 状态", en(st, MOTOR_STATUS), f"0x{st:02X}"))
        fs.append(F(f"电机[{i+1}] 控制器温度", phys_show(ct, 1, 40, "℃"), f"0x{ct:02X}"))
        fs.append(F(f"电机[{i+1}] 转速", phys_raw(sp, 32000, 1, "r/min"), f"0x{sp:04X}", desc="偏移量32000"))
        fs.append(F(f"电机[{i+1}] 转矩", phys_raw(tq, 200000, 0.1, "N·m"), f"0x{tq:08X}", desc="偏移量200000,4字节,最小计量单元0.1N·m"))
        fs.append(F(f"电机[{i+1}] 温度", phys_show(mt, 1, 40, "℃"), f"0x{mt:02X}"))
    return 1 + count * per, fs


def _inf_2025_fuel_cell(data: bytes) -> tuple[int, list[dict]]:
    if len(data) < 18:
        return 0, [F("燃料电池数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    vo, off = u16(data, off); fs.append(F("燃料电池电堆电压", phys_show(vo, 0.1, 0, "V"), f"0x{vo:04X}"))
    cu, off = u16(data, off); fs.append(F("燃料电池电堆电流", phys_show(cu, 0.1, 0, "A"), f"0x{cu:04X}"))
    pn, off = u16(data, off); fs.append(F("冷却水出水口温度探针总数", pn, f"0x{pn:04X}"))
    if len(data) < off + pn + 12:
        return 0, [F("燃料电池数据长度不足", hex_str(data), hex_str(data))]
    temps_raw, off = take(data, off, pn)
    fs.append(F("冷却水出水口温度", [phys_show(b, 1, 40, "℃") for b in temps_raw], temps_raw.hex(" ").upper()))
    ht, off = u16(data, off); fs.append(F("氢系统中最高温度", phys_show(ht, 0.1, 40, "℃"), f"0x{ht:04X}"))
    hp, off = u8(data, off); fs.append(F("氢系统中最高温度探针代号", hp, f"0x{hp:02X}"))
    hc, off = u16(data, off); fs.append(F("氢气最高浓度", phys_show(hc, 0.0001, 0, "%"), f"0x{hc:04X}", desc="0~60000表示0~6%"))
    cs, off = u8(data, off); fs.append(F("氢气最高浓度传感器代号", cs, f"0x{cs:02X}"))
    pr, off = u16(data, off); fs.append(F("氢气最高压力", phys_show(pr, 0.1, 0, "MPa"), f"0x{pr:04X}"))
    ps, off = u8(data, off); fs.append(F("氢气最高压力传感器代号", ps, f"0x{ps:02X}"))
    dc, off = u8(data, off); fs.append(F("高压DC/DC状态", en(dc, DC_STATUS), f"0x{dc:02X}"))
    h2, off = u8(data, off); fs.append(F("剩余氢量百分比", f"{h2}%", f"0x{h2:02X}"))
    dt, _ = u8(data, off); fs.append(F("DC/DC控制器温度", phys_show(dt, 1, 40, "℃"), f"0x{dt:02X}"))
    return off, fs


def _inf_2025_engine(data: bytes) -> tuple[int, list[dict]]:
    if len(data) < 2:
        return 0, [F("发动机数据长度不足", hex_str(data), hex_str(data))]
    cs, _ = u16(data, 0)
    return 2, [F("曲轴转速", phys_show(cs, 1, 0, "r/min"), f"0x{cs:04X}")]


def _inf_2025_alarm(data: bytes) -> tuple[int, list[dict]]:
    if len(data) < 5:
        return 0, [F("报警数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    lv, off = u8(data, off)
    lv_txt = {0: "无故障", 1: "1级故障", 2: "2级故障", 3: "3级故障", 4: "4级故障(热事件)"}.get(
        lv, en(lv, {0xFE: "异常", 0xFF: "无效"})
    )
    fs.append(F("最高报警等级", lv_txt, f"0x{lv:02X}"))
    gf, off = u32(data, off)
    fs.append(F("通用报警标志", f"0x{gf:08X} ({alarm_flags_desc(gf, '2025')})", f"0x{gf:08X}"))
    for label, code_len in (("可充电储能装置", 4), ("驱动电机", 4), ("发动机", 4), ("其他", 4)):
        cnt, off = u8(data, off)
        fs.append(F(f"{label}故障总数", cnt, f"0x{cnt:02X}"))
        if len(data) < off + cnt * code_len:
            return 0, [F("报警数据长度不足", hex_str(data), hex_str(data))]
        codes_raw, off = take(data, off, cnt * code_len)
        codes = [codes_raw[i:i + code_len].hex(" ").upper() for i in range(0, len(codes_raw), code_len)]
        fs.append(F(f"{label}故障代码列表", codes, codes_raw.hex(" ").upper()))
    if len(data) < off + 1:
        return off, fs
    n5, off = u8(data, off)
    fs.append(F("通用报警故障总数", n5, f"0x{n5:02X}"))
    if len(data) < off + n5 * 2:
        return 0, [F("报警数据长度不足", hex_str(data), hex_str(data))]
    gl_raw, off = take(data, off, n5 * 2)
    gl = []
    for j in range(0, len(gl_raw), 2):
        gl.append({"标志位序号": gl_raw[j], "故障等级": gl_raw[j + 1]})
    fs.append(F("通用报警故障等级列表", gl, gl_raw.hex(" ").upper()))
    return off, fs


def _inf_2025_battery_voltage(data: bytes) -> tuple[int, list[dict]]:
    if not data:
        return 0, [F("动力蓄电池最小并联单元电压数据长度不足", "", "")]
    cnt, off = u8(data, 0)
    fs = [F("动力蓄电池包个数", cnt, f"0x{cnt:02X}")]
    for i in range(cnt):
        if len(data) < off + 7:
            return 0, [F("动力蓄电池最小并联单元电压数据长度不足", hex_str(data), hex_str(data))]
        no, off = u8(data, off)
        vo, off = u16(data, off)
        cu, off = u16(data, off)
        total, off = u16(data, off)
        fs.append(F(f"电池包[{i+1}] 动力蓄电池包号", no, f"0x{no:02X}"))
        fs.append(F(f"电池包[{i+1}] 动力蓄电池包电压", phys_show(vo, 0.1, 0, "V"), f"0x{vo:04X}"))
        fs.append(F(f"电池包[{i+1}] 动力蓄电池包电流", phys_show(cu, 0.1, 3000, "A"), f"0x{cu:04X}", desc="偏移量3000A"))
        fs.append(F(f"电池包[{i+1}] 最小并联单元总数", total, f"0x{total:04X}"))
        if len(data) < off + total * 2:
            return 0, [F("动力蓄电池最小并联单元电压数据长度不足", hex_str(data), hex_str(data))]
        cells_raw, off = take(data, off, total * 2)
        cells = [phys_show(int.from_bytes(cells_raw[j:j + 2], "big"), 0.001, 0, "V") for j in range(0, len(cells_raw), 2)]
        fs.append(F(f"电池包[{i+1}] 最小并联单元电压", cells, cells_raw.hex(" ").upper()))
    return off, fs


def _inf_2025_battery_temp(data: bytes) -> tuple[int, list[dict]]:
    if not data:
        return 0, [F("动力蓄电池温度数据长度不足", "", "")]
    cnt, off = u8(data, 0)
    fs = [F("动力蓄电池包个数", cnt, f"0x{cnt:02X}")]
    for i in range(cnt):
        if len(data) < off + 3:
            return 0, [F("动力蓄电池温度数据长度不足", hex_str(data), hex_str(data))]
        no, off = u8(data, off)
        pn, off = u16(data, off)
        fs.append(F(f"电池包[{i+1}] 动力蓄电池包号", no, f"0x{no:02X}"))
        fs.append(F(f"电池包[{i+1}] 温度探针个数", pn, f"0x{pn:04X}"))
        if len(data) < off + pn:
            return 0, [F("动力蓄电池温度数据长度不足", hex_str(data), hex_str(data))]
        temps_raw, off = take(data, off, pn)
        fs.append(F(f"电池包[{i+1}] 各温度探针温度值", [phys_show(b, 1, 40, "℃") for b in temps_raw], temps_raw.hex(" ").upper()))
    return off, fs


def _inf_2025_fuel_cell_stack(data: bytes) -> tuple[int, list[dict]]:
    if not data:
        return 0, [F("燃料电池电堆数据长度不足", "", "")]
    cnt, off = u8(data, 0)
    per = 6
    if len(data) < 1 + cnt * per:
        return 0, [F("燃料电池电堆数据长度不足", hex_str(data), hex_str(data))]
    fs = [F("燃料电池电堆个数", cnt, f"0x{cnt:02X}")]
    for i in range(cnt):
        base = off + i * per
        no = data[base]
        h2p = int.from_bytes(data[base + 1:base + 3], "big")
        ap = int.from_bytes(data[base + 3:base + 5], "big")
        at = data[base + 5]
        fs.append(F(f"电堆[{i+1}] 电堆序号", no, f"0x{no:02X}"))
        fs.append(F(f"电堆[{i+1}] 氢气入口压力", phys_show(h2p, 0.1, 100, "kPa"), f"0x{h2p:04X}", desc="偏移量100kPa"))
        fs.append(F(f"电堆[{i+1}] 空气入口压力", phys_show(ap, 0.1, 100, "kPa"), f"0x{ap:04X}", desc="偏移量100kPa"))
        fs.append(F(f"电堆[{i+1}] 空气入口温度", phys_show(at, 1, 40, "℃"), f"0x{at:02X}"))
    return 1 + cnt * per, fs


def _inf_2025_supercap(data: bytes) -> tuple[int, list[dict]]:
    if len(data) < 9:
        return 0, [F("超级电容器数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    no, off = u8(data, off); fs.append(F("超级电容管理系统号", no, f"0x{no:02X}"))
    tv, off = u16(data, off); fs.append(F("超级电容总电压", phys_show(tv, 0.1, 0, "V"), f"0x{tv:04X}"))
    tc, off = u16(data, off); fs.append(F("超级电容总电流", phys_show(tc, 0.1, 3000, "A"), f"0x{tc:04X}", desc="偏移量3000A"))
    m, off = u16(data, off); fs.append(F("超级电容单体总数", m, f"0x{m:04X}"))
    if len(data) < off + m * 2:
        return 0, [F("超级电容器数据长度不足", hex_str(data), hex_str(data))]
    cells_raw, off = take(data, off, m * 2)
    cells = [phys_show(int.from_bytes(cells_raw[j:j + 2], "big"), 0.001, 0, "V") for j in range(0, len(cells_raw), 2)]
    fs.append(F("超级电容单体电压", cells, cells_raw.hex(" ").upper()))
    pn, off = u16(data, off); fs.append(F("超级电容温度探针总数", pn, f"0x{pn:04X}"))
    if len(data) < off + pn:
        return 0, [F("超级电容器数据长度不足", hex_str(data), hex_str(data))]
    temps_raw, off = take(data, off, pn)
    fs.append(F("探针温度值", [phys_show(b, 1, 40, "℃") for b in temps_raw], temps_raw.hex(" ").upper()))
    return off, fs


def _inf_2025_supercap_extreme(data: bytes) -> tuple[int, list[dict]]:
    need = 18
    if len(data) < need:
        return 0, [F("超级电容器极值数据长度不足", hex_str(data), hex_str(data))]
    off = 0
    fs = []
    a, off = u8(data, off); fs.append(F("最高电压管理系统号", a, f"0x{a:02X}"))
    b, off = u16(data, off); fs.append(F("最高电压超级电容单体代号", b, f"0x{b:04X}"))
    c, off = u16(data, off); fs.append(F("超级电容单体电压最高值", phys_show(c, 0.001, 0, "V"), f"0x{c:04X}"))
    d, off = u8(data, off); fs.append(F("最低电压管理系统号", d, f"0x{d:02X}"))
    e, off = u16(data, off); fs.append(F("最低电压超级电容单体代号", e, f"0x{e:04X}"))
    g, off = u16(data, off); fs.append(F("超级电容单体电压最低值", phys_show(g, 0.001, 0, "V"), f"0x{g:04X}"))
    h, off = u8(data, off); fs.append(F("最高温度管理系统号", h, f"0x{h:02X}"))
    i, off = u16(data, off); fs.append(F("最高温度探针代号", i, f"0x{i:04X}"))
    j, off = u8(data, off); fs.append(F("最高温度值", phys_show(j, 1, 40, "℃"), f"0x{j:02X}"))
    k, off = u8(data, off); fs.append(F("最低温度管理系统号", k, f"0x{k:02X}"))
    l, off = u16(data, off); fs.append(F("最低温度探针代号", l, f"0x{l:04X}"))
    m, _ = u8(data, off); fs.append(F("最低温度值", phys_show(m, 1, 40, "℃"), f"0x{m:02X}"))
    return need, fs


# 2025 实时信息尾部的数字签名（在信息体之后）
def _dec_2025_signature_tail(data: bytes) -> list[dict]:
    if len(data) < 3:
        return [F("签名信息(原始)", data.hex(" ").upper(), data.hex(" ").upper())]
    return _dec_signature(data)


# ---------------------------------------------------------------- 输入读取

def load_input(data: bytes, filename: str = "") -> bytes:
    """自动识别：二进制 / 纯十六进制文本 / hexdump 文本。"""
    if not data:
        return b""
    # 尝试按文本解析
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return data  # 二进制
    lines = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("//"):
            continue
        lines.append(s)
    if not lines:
        return b""
    tokens = []
    for line in lines:
        # hexdump 行：地址 + 十六进制列 + ASCII
        m = re.match(r"^[0-9a-fA-F]{8}\s+", line)
        body = line
        if m:
            body = line[m.end():]
            body = body.split("|", 1)[0]  # 去掉 ASCII 列
        toks = re.findall(r"(?i)(?:0x)?([0-9a-fA-F]{2})", body)
        tokens.extend(toks)
    if not tokens:
        return b""
    hexstr = "".join(tokens)
    if len(hexstr) % 2 != 0:
        return data  # 不是规范的十六进制文本，按二进制处理
    try:
        return bytes.fromhex(hexstr)
    except ValueError:
        return data


# ---------------------------------------------------------------- 输出格式化

def _jsonable(field: dict):
    return {
        "字段": field["name"],
        "值": field["value"],
        "原始值": field.get("raw", ""),
        "单位/说明": field.get("unit", "") + ("；" + field["desc"] if field.get("desc") else ""),
    }


def frame_to_dict(frame: dict) -> dict:
    d = {
        "offset": frame.get("offset"),
        "length": frame.get("length"),
        "version": frame.get("version"),
        "error": frame.get("error"),
    }
    if "header" in frame:
        h = frame["header"]
        d["header"] = {
            "起始符": h["start"],
            "命令标识": f"0x{h['command']:02X}",
            "命令名称": h["command_name"],
            "应答标志": f"0x{h['response']:02X}",
            "应答名称": h["response_name"],
            "VIN": h["vin"],
            "数据单元加密方式": f"0x{h['encrypt']:02X}",
            "加密方式名称": h["encrypt_name"],
            "数据单元长度": h["data_length"],
        }
    if "bcc" in frame:
        d["校验码"] = {
            "期望值": f"0x{frame['bcc']['expected']:02X}",
            "实际值": f"0x{frame['bcc']['actual']:02X}",
            "一致": frame["bcc"]["ok"],
        }
    if "trailing_0d" in frame:
        d["结尾0x0D"] = frame["trailing_0d"]
    if frame.get("data") is not None:
        d["数据单元"] = [_jsonable(f) for f in frame["data"]]
    if frame.get("data_error"):
        d["数据单元解析错误"] = frame["data_error"]
    if frame.get("data_raw") and frame.get("data") is None:
        d["数据单元原始数据"] = frame["data_raw"]
    return d


def format_text(frames: list[dict]) -> str:
    out = io.StringIO()
    for i, f in enumerate(frames):
        if "error" in f and "header" not in f:
            out.write(f"[帧 {i + 1}] 偏移0x{f.get('offset', 0):08X} 错误: {f.get('error')}\n")
            continue
        h = f["header"]
        ok = "通过" if f["bcc"]["ok"] else "不通过"
        out.write(f"──────────────────────────── 帧 {i + 1} ────────────────────────────\n")
        out.write(f"帧偏移: 0x{f['offset']:08X}  帧长度: {f['length']} 字节  版本: GB/T 32960.3-{f['version']}  BCC校验: {ok}\n")
        out.write(f"起始符: {h['start']}  命令标识: 0x{h['command']:02X} {h['command_name']}\n")
        out.write(f"应答标志: 0x{h['response']:02X} {h['response_name']}\n")
        out.write(f"VIN: {h['vin']}\n")
        out.write(f"数据单元加密方式: 0x{h['encrypt']:02X} {h['encrypt_name']}\n")
        out.write(f"数据单元长度: {h['data_length']}\n")
        if f.get("trailing_0d"):
            out.write("(帧尾带 0x0D 结束符，已兼容处理)\n")
        if f.get("data_error"):
            out.write(f"数据单元: 解析错误 - {f['data_error']}\n")
            out.write(f"数据单元原始数据: {f.get('data_raw', '')}\n")
        elif f.get("data") is not None:
            out.write("数据单元:\n")
            for field in f["data"]:
                val = field["value"]
                if isinstance(val, list):
                    val = "[" + ", ".join(str(x) for x in val) + "]"
                elif isinstance(val, dict):
                    val = json.dumps(val, ensure_ascii=False)
                line = f"  {field['name']}: {val}"
                if field.get("raw"):
                    line += f"  (原始: {field['raw']})"
                if field.get("unit"):
                    line += f"  [{field['unit']}]"
                if field.get("desc"):
                    line += f"  {field['desc']}"
                out.write(line + "\n")
        if "bcc" in f:
            out.write(f"校验码: 期望0x{f['bcc']['expected']:02X} 实际0x{f['bcc']['actual']:02X} ({ok})\n")
        out.write("")
    return out.getvalue()


def format_json(frames: list[dict]) -> str:
    return json.dumps([frame_to_dict(f) for f in frames], ensure_ascii=False, indent=2)


def format_jsonl(frames: list[dict]) -> str:
    return "\n".join(json.dumps(frame_to_dict(f), ensure_ascii=False) for f in frames)


def format_csv(frames: list[dict]) -> str:
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["帧序号", "偏移", "长度", "版本", "命令", "命令名称", "应答", "VIN", "加密方式", "数据长度", "BCC校验", "错误"])
    for i, f in enumerate(frames):
        if "header" not in f:
            w.writerow([i + 1, f.get("offset", ""), "", "", "", "", "", "", "", "", "", f.get("error", "")])
            continue
        h = f["header"]
        bcc = f.get("bcc", {})
        w.writerow([
            i + 1, f.get("offset", ""), f.get("length", ""), f.get("version", ""),
            f"0x{h['command']:02X}", h["command_name"], f"0x{h['response']:02X}",
            h["vin"], f"0x{h['encrypt']:02X}", h["data_length"],
            "OK" if bcc.get("ok") else "FAIL", f.get("data_error", ""),
        ])
    return out.getvalue()


# ---------------------------------------------------------------- 样例生成

def make_frame(version: str, cmd: int, resp: int, vin: str, data: bytes) -> bytes:
    header = HEADER_2016 if version == "2016" else HEADER_2025
    vin_b = vin.encode("ascii", "replace")[:17].ljust(17, b" ")
    body = bytes([cmd, resp]) + vin_b + bytes([0x01]) + len(data).to_bytes(2, "big") + data
    return header + body + bytes([bcc(body)])


def bcd_time(y: int, mo: int, d: int, h: int, mi: int, s: int) -> bytes:
    return bytes([
        ((y % 100) // 10) << 4 | (y % 100) % 10,
        (mo // 10) << 4 | mo % 10,
        (d // 10) << 4 | d % 10,
        (h // 10) << 4 | h % 10,
        (mi // 10) << 4 | mi % 10,
        (s // 10) << 4 | s % 10,
    ])


def gen_samples(outdir: str) -> dict[str, bytes]:
    vin = "LSFD03204JC001595"
    samples: dict[str, bytes] = {}

    # ---------- 2016 ----------
    login16 = bcd_time(2026, 8, 11, 12, 30, 45) + (1).to_bytes(2, "big") + b"12345678901234567890" + bytes([1, 6]) + b"ABCDEF"
    samples["2016_车辆登入"] = make_frame("2016", 0x01, 0xFE, vin, login16)

    rt16 = bcd_time(2026, 8, 11, 12, 30, 50)
    # 整车数据
    vehicle16 = bytes([1, 3, 1]) + (2000).to_bytes(2, "big") + (123456).to_bytes(4, "big") + (3500).to_bytes(2, "big") + (15000).to_bytes(2, "big") + bytes([80, 1, 5]) + (5000).to_bytes(2, "big") + bytes([0, 101])
    rt16 += bytes([0x01]) + vehicle16
    # 驱动电机
    motor16 = bytes([1]) + bytes([1, 1, 165]) + (30000).to_bytes(2, "big") + (25000).to_bytes(2, "big") + bytes([165]) + (30000).to_bytes(2, "big") + (11000).to_bytes(2, "big")
    rt16 += bytes([0x02]) + motor16
    # 车辆位置
    loc16 = bytes([0]) + (116397000).to_bytes(4, "big") + (39907000).to_bytes(4, "big")
    rt16 += bytes([0x05]) + loc16
    # 可充电储能装置电压
    bv16 = bytes([1, 1]) + (3500).to_bytes(2, "big") + (15000).to_bytes(2, "big") + (2).to_bytes(2, "big") + (1).to_bytes(2, "big") + (2).to_bytes(2, "big") + (3500).to_bytes(2, "big") + (3501).to_bytes(2, "big")
    rt16 += bytes([0x08]) + bv16
    # 可充电储能装置温度
    bt16 = bytes([1, 1]) + (2).to_bytes(2, "big") + bytes([80, 81])
    rt16 += bytes([0x09]) + bt16
    # 报警
    alarm16 = bytes([1]) + (0x0003).to_bytes(2, "big") + bytes([1]) + (0x00C8).to_bytes(2, "big") + bytes([0, 0, 0])
    rt16 += bytes([0x07]) + alarm16
    samples["2016_实时信息"] = make_frame("2016", 0x02, 0xFE, vin, rt16)

    samples["2016_心跳"] = make_frame("2016", 0x07, 0xFE, vin, b"")
    logout16 = bcd_time(2026, 8, 11, 18, 0, 0) + (1).to_bytes(2, "big")
    samples["2016_车辆登出"] = make_frame("2016", 0x04, 0xFE, vin, logout16)

    # ---------- 2025 ----------
    pack_codes = [f"B{i:023d}" for i in range(1, 4)]  # 每段 24 位
    login25 = (
        bcd_time(2026, 8, 11, 15, 30, 0)
        + (1).to_bytes(2, "big")
        + b"12345678901234567890"
        + bytes([2, 1, 2])
        + b"".join(c.encode("ascii") for c in pack_codes)
    )
    samples["2025_车辆登入"] = make_frame("2025", 0x01, 0xFE, vin, login25)

    rt25 = bcd_time(2026, 8, 11, 15, 30, 30)
    vehicle25 = bytes([1, 1, 1]) + (3000).to_bytes(2, "big") + (1234567).to_bytes(4, "big") + (35000).to_bytes(2, "big") + (31000).to_bytes(2, "big") + bytes([85, 1, 5]) + (10000).to_bytes(2, "big")
    rt25 += bytes([0x01]) + vehicle25
    motor25 = bytes([1]) + bytes([1, 1, 165]) + (32200).to_bytes(2, "big") + (200500).to_bytes(4, "big") + bytes([165])
    rt25 += bytes([0x02]) + motor25
    loc25 = bytes([0, 2]) + (116397000).to_bytes(4, "big") + (39907000).to_bytes(4, "big")
    rt25 += bytes([0x05]) + loc25
    alarm25 = bytes([0]) + (0).to_bytes(4, "big") + bytes([0, 0, 0, 0, 0])
    rt25 += bytes([0x06]) + alarm25
    bv25 = bytes([2, 1]) + (35000).to_bytes(2, "big") + (31000).to_bytes(2, "big") + (2).to_bytes(2, "big") + (3500).to_bytes(2, "big") + (3501).to_bytes(2, "big") + bytes([2]) + (35100).to_bytes(2, "big") + (30500).to_bytes(2, "big") + (2).to_bytes(2, "big") + (3510).to_bytes(2, "big") + (3511).to_bytes(2, "big")
    rt25 += bytes([0x07]) + bv25
    bt25 = bytes([1, 1]) + (2).to_bytes(2, "big") + bytes([85, 86])
    rt25 += bytes([0x08]) + bt25
    sig = bytes([32]) + b"\x52" * 32 + bytes([32]) + b"\x53" * 32
    rt25 += sig
    samples["2025_实时信息_带签名"] = make_frame("2025", 0x02, 0xFE, vin, rt25)

    plogin25 = bcd_time(2026, 8, 11, 9, 0, 0) + (1).to_bytes(2, "big") + b"platform01".ljust(12, b" ") + b"pwd1234567890".ljust(20, b" ") + bytes([1])
    samples["2025_平台登入"] = make_frame("2025", 0x05, 0xFE, "110000LSFD03204JC", plogin25)
    logout25 = bcd_time(2026, 8, 11, 18, 5, 0) + (1).to_bytes(2, "big")
    samples["2025_车辆登出"] = make_frame("2025", 0x04, 0xFE, vin, logout25)

    # 混合文件（多帧粘包）
    mixed = b"".join([
        samples["2016_车辆登入"], samples["2016_实时信息"], samples["2016_心跳"],
        samples["2025_车辆登入"], samples["2025_实时信息_带签名"],
    ])
    samples["混合报文_多帧"] = mixed

    # 校验码错误样例
    bad = bytearray(samples["2016_实时信息"])
    bad[30] ^= 0xFF
    samples["2016_实时信息_校验码错误"] = bytes(bad)

    os.makedirs(outdir, exist_ok=True)
    for name, blob in samples.items():
        base = os.path.join(outdir, re.sub(r"[^\w\-.]", "_", name))
        with open(base + ".bin", "wb") as f:
            f.write(blob)
        with open(base + ".hex", "w", encoding="utf-8") as f:
            f.write(hexdump(blob))
    return samples


# ---------------------------------------------------------------- 命令行

def _read_stdin() -> bytes:
    """读取 stdin；窗口模式（无控制台）下 sys.stdin 为 None，返回空。"""
    if sys.stdin is None:
        return b""
    try:
        return sys.stdin.buffer.read()
    except Exception:
        return b""


def _out_stream():
    """返回输出流。窗口模式（无控制台）下 sys.stdout 为 None，改为写入文件。"""
    if sys.stdout is not None:
        return sys.stdout, None
    path = os.path.join(os.getcwd(), "GB32960解析结果.txt")
    return open(path, "w", encoding="utf-8"), path


def _finish_out(out, out_path):
    try:
        out.flush()
    except Exception:
        pass
    if out_path:
        try:
            out.close()
        except Exception:
            pass


def cli_main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="gb32960_parser",
        description="GB/T 32960.3-2016/2025 电动汽车远程服务与管理系统报文解析工具",
    )
    ap.add_argument("file", nargs="?", help="输入文件（二进制或十六进制文本），省略时从 stdin 读取")
    ap.add_argument("--hex", help="直接传入十六进制字符串（可含空格/0x/换行）")
    ap.add_argument("--format", choices=["text", "json", "jsonl", "csv"], default="text", help="输出格式（默认 text）")
    ap.add_argument("--version", choices=["2016", "2025"], default=None, help="强制按指定版本解析")
    ap.add_argument("--gen-samples", metavar="DIR", help="生成样例报文到指定目录")
    ap.add_argument("--gui", action="store_true", help="启动图形界面")
    args = ap.parse_args(argv)

    if args.gui:
        return gui_main()
    if args.gen_samples:
        samples = gen_samples(args.gen_samples)
        for name in samples:
            print(f"已生成: {name} (.bin/.hex)")
        return 0

    if args.hex:
        raw = load_input(args.hex.encode("utf-8"), "")
    elif args.file:
        with open(args.file, "rb") as f:
            raw = load_input(f.read(), args.file)
    else:
        if sys.stdin is None:
            raw = b""
        else:
            try:
                if sys.stdin.isatty():
                    # 无参数且为交互式控制台：显示帮助，避免阻塞等待输入
                    ap.print_help()
                    return 0
            except Exception:
                pass
            raw = _read_stdin()
        if not raw:
            # 没有可解析的输入（如窗口模式下双击运行）：启动图形界面
            return gui_main()

    out, out_path = _out_stream()
    if not raw:
        out.write("没有可解析的数据。\n")
        _finish_out(out, out_path)
        return 1

    frames = scan_frames(raw, force_version=args.version)
    if not frames:
        out.write("未找到符合 GB/T 32960 帧结构的报文。\n")
        _finish_out(out, out_path)
        return 1
    if args.format == "text":
        out.write(format_text(frames))
    elif args.format == "json":
        out.write(format_json(frames) + "\n")
    elif args.format == "jsonl":
        out.write(format_jsonl(frames) + "\n")
    elif args.format == "csv":
        out.write(format_csv(frames))
    _finish_out(out, out_path)
    return 0


# ---------------------------------------------------------------- 图形界面

def gui_main(initial_file: str | None = None) -> int:
    root = tk.Tk()
    root.title(f"GB/T 32960 报文解析工具 v{VERSION} (2016 / 2025)")
    root.geometry("980x760")

    top = ttk.Frame(root, padding=8)
    top.pack(fill="x")
    ttk.Label(top, text="输入十六进制文本或选择文件：").pack(side="left")
    ttk.Button(top, text="打开文件", command=lambda: _gui_open()).pack(side="left", padx=6)
    ttk.Button(top, text="解析", command=lambda: _gui_parse()).pack(side="left", padx=6)
    ttk.Button(top, text="导出结果", command=lambda: _gui_export()).pack(side="left", padx=6)
    ttk.Button(top, text="生成示例", command=lambda: _gui_samples()).pack(side="left", padx=6)

    fmt_var = tk.StringVar(value="text")
    ttk.Label(top, text="输出格式:").pack(side="left", padx=(12, 0))
    ttk.Combobox(top, textvariable=fmt_var, values=["text", "json", "jsonl", "csv"], width=6, state="readonly").pack(side="left")

    inp = scrolledtext.ScrolledText(root, height=10, font=("Consolas", 10))
    inp.pack(fill="both", expand=False, padx=8, pady=(0, 4))

    out = scrolledtext.ScrolledText(root, height=24, font=("Consolas", 10))
    out.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    if initial_file and os.path.isfile(initial_file):
        try:
            with open(initial_file, "rb") as f:
                parsed = load_input(f.read(), initial_file)
            inp.insert("1.0", parsed.hex(" ").upper())
            out.insert("end", f"[已加载] {os.path.basename(initial_file)}，共 {len(parsed)} 字节\n")
        except Exception as exc:
            out.insert("end", f"[加载失败] {initial_file}: {exc}\n")

    def _gui_open():
        path = filedialog.askopenfilename(
            title="选择报文文件",
            filetypes=[("所有文件", "*.*"), ("二进制", "*.bin *.dat"), ("文本", "*.txt *.hex *.log")],
        )
        if not path:
            return
        try:
            with open(path, "rb") as f:
                data = f.read()
            parsed = load_input(data, path)
            inp.delete("1.0", "end")
            inp.insert("1.0", parsed.hex(" ").upper())
            out.insert("end", f"[已加载] {os.path.basename(path)}，共 {len(parsed)} 字节\n")
        except Exception as exc:
            messagebox.showerror("错误", str(exc))

    def _gui_parse():
        text = inp.get("1.0", "end")
        try:
            raw = load_input(text.encode("utf-8"), "")
        except Exception as exc:
            messagebox.showerror("错误", f"输入解析失败：{exc}")
            return
        frames = scan_frames(raw)
        out.delete("1.0", "end")
        if not frames:
            out.insert("end", "未找到符合 GB/T 32960 帧结构的报文。\n")
            return
        fmt = fmt_var.get()
        if fmt == "text":
            out.insert("end", format_text(frames))
        elif fmt == "json":
            out.insert("end", format_json(frames))
        elif fmt == "jsonl":
            out.insert("end", format_jsonl(frames))
        else:
            out.insert("end", format_csv(frames))

    def _gui_export():
        text = out.get("1.0", "end").rstrip("\n")
        if not text:
            messagebox.showinfo("提示", "没有可导出的内容")
            return
        path = filedialog.asksaveasfilename(
            title="导出解析结果", defaultextension=".txt",
            filetypes=[("文本", "*.txt"), ("JSON", "*.json"), ("CSV", "*.csv"), ("所有文件", "*.*")],
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        messagebox.showinfo("完成", f"已导出到：\n{path}")

    def _gui_samples():
        path = filedialog.askdirectory(title="选择样例输出目录")
        if not path:
            return
        gen_samples(path)
        messagebox.showinfo("完成", f"样例已生成到：\n{path}")

    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(cli_main(sys.argv[1:]))
