# -*- coding: utf-8 -*-
"""图形界面启动器：窗口模式 exe 直接打开 GUI，可接收文件参数（拖拽打开）。"""

import os
import sys

from gb32960_parser import gui_main

if __name__ == "__main__":
    initial = None
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        initial = sys.argv[1]
    raise SystemExit(gui_main(initial_file=initial))
