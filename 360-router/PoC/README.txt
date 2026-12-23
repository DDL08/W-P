用法：
    python exp.py <router-lan-ip> --authorized
    python exp.py 127.0.0.1 --authorized --telnet-port 2323   # 本地实验环境
依赖：
    Python 3.8+，仅标准库
说明：
    脚本会真实发送请求：TCP 8787 认证、发送 rework、telnet 登录并执行 id。
    仅用于自有设备或书面授权目标。详细链路与验证截图见同包《漏洞提交详情表.docx》（截图在最后一页）。
