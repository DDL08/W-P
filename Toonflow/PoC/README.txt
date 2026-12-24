用法：
    python exp.py http://TARGET:3000
    # 需要过 Yakit 代理时：python exp.py http://TARGET:3000 http://127.0.0.1:8083
依赖：
    Python 3.8+，仅标准库
说明：
    向 /api/providers/debug/run 提交逃逸 source；Origin 与 Host 保持一致，
    并带 x-toonflow-workspace: 1。payload 不含 terminal 标识符，不触发 428。
    命令输出写入 %TEMP%\toonflow_rce_proof.txt。
    详细链路见同目录《漏洞提交详情表.docx》。
