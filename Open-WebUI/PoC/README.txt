用法：
    python exp.py http://TARGET [ACTION_ID]
    # 默认 ACTION_ID 见脚本首部；普通用户账号可用环境变量 OWUI_EMAIL / OWUI_PASSWORD 指定。
依赖：
    Python 3.8+，仅标准库。
说明：
    脚本会真实发送请求；详细链路与验证截图见同包《漏洞提交详情表.docx》（截图在最后一页）。
    脚本会通过 /api/v1/auths/sessions 申请可再生会话，并用 stdlib WebSocket 建立 Tether presence 后调用目标 Action。
