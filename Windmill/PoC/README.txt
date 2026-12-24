用法：
    python exp.py https://TARGET
依赖：
    Python 3.8+，仅标准库
说明：
    需先准备一个普通 workspace 成员账号（默认 developer，非 super_admin）。
    脚本默认使用本环境账号 tenant3@example.com，可通过参数覆盖：
        python exp.py https://TARGET [workspace] [email] [password]
    脚本会创建并运行一次 bash 任务，任务输出证明 uid=0、全部 capability、
    宿主机块设备 /dev/sda2 可 O_RDWR 打开并读出 ext4 魔数。
    详细链路与验证截图见同包《漏洞提交详情表.docx》（截图在最后一页）。
