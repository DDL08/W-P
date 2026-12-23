用法：
    python3 exp.py
依赖：
    Python 3.8+，仅标准库。
    本机需有最小 Electron 复现工程（默认 /tmp/glm-v-poc），包含：
      - Electron 37.2.3 二进制（或通过 ELECTRON_BIN 指定）
      - markdown-it 14.1.0（node_modules/markdown-it/dist/markdown-it.min.js）
      - 复刻 vlm-helper 漏洞路径的 main.js / preload.js / index.html
说明：
    这是桌面客户端漏洞，没有远程 HTTP 目标。脚本启动本地 mock 模型接口，
    下发含恶意 HTML 的模型消息，驱动最小 Electron 工程完成
    XSS → showHtmlPreview → nodeIntegration 预览窗 RCE。
    判定：输出 XSS_CONFIRMED=1、RCE_CONFIRMED=1，并生成
    /tmp/glm-v-rce-id（内容为 id 命令输出）。
    详细链路与验证截图见同包《漏洞提交详情表.docx》（截图在最后一页）。
