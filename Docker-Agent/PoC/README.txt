用法：
    python exp.py --port 8099
    python exp.py --port 8099 --proxy http://127.0.0.1:8083 --host lvh.me
依赖：
    Python 3.8+，仅标准库
说明：
    脚本发送带伪造 Host/Origin/Sec-Fetch-Site 与 text/plain 的 /v1/chat/completions 请求，
    模拟 DNS rebinding 成功后的浏览器同源请求；服务端返回 200 且 SSE 中出现读到的文件内容时，
    打印 RESULT=DNS_REBIND_FILE_READ_CONFIRMED。
    默认读取 C:\Users\Public\docker_agent_proof.txt，可用 --file 指向任意可读文件。
    详细链路与验证截图见同包《漏洞提交详情表.docx》（截图在最后一页）。
