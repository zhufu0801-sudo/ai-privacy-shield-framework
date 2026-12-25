# 服务器版：知筑网关装在 Linux 服务器上

网关和知筑装在同一台服务器，只监听 `127.0.0.1`。员工照常打开知筑的网址，发给云端模型的请求先经过网关。

## 安装和更新

把项目文件夹放到服务器上，然后：

    sudo bash deploy/install-server.sh              # 安装或更新网关，不动知筑
    sudo bash deploy/install-server.sh --connect    # 再让知筑经过它，并重启知筑
    sudo bash deploy/install-server.sh --disconnect # 知筑改回直接连模型服务

- 需要 Python 3.12 或 3.13（Ubuntu 24.04 自带 3.12，另装 `python3.12-venv`）。
- 新版本起不来时自动退回上一个版本；保留最近 5 个版本。
- 改知筑的设置前先备份原文件，知筑设置里只加或删两行；写坏了或知筑起不来时自动还原。
- 每个版本自带 Python 环境和服务文件，退回时一起退回。

## 位置

| 内容 | 位置 |
|---|---|
| 程序 | `/opt/ai-privacy-shield/current`（root 所有，只读） |
| 账本、每日次数、停用状态、本机密钥 | `/var/lib/ai-privacy-shield`（只有专用账号 `aishield` 能读） |
| 账本加密密钥 | `/etc/ai-privacy-shield/seal-key`（只有 root 能读，由 systemd 交给服务） |
| 模型服务地址、端口 | `/etc/ai-privacy-shield/shield.env` |

## 账本加密密钥

- 用 AES-256-GCM 加密，每次写入都用新的派生密钥。没有密钥文件时网关不启动，不会改用明文。
- **丢了密钥，账本就读不出来**：安装后把 `seal-key` 另存一份到别处（不要和备份放在一起）。
- 账本还在而密钥文件不见了时，安装脚本会停下：把备份的密钥放回去再运行。确实找不回来时加 `--new-key`，旧账本会另存（读不出来），重新开始记。
- 换密钥：新密钥写在第一行，旧的留在下面，重启服务；旧账本仍能读，新写入用新密钥。
- 能拿到 root 权限的人可以读密钥和账本；这一层防的是拿到磁盘或备份的人。
