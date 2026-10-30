# ssh-sudo

Go 製作的 OpenSSH 包裝程式。讓你在自己的終端輸入一次 sudo 密碼，之後由 Codex 等工具呼叫 `ssh-sudo` 執行遠端命令。

密碼只暫存在本機代理的記憶體。可設定套用所有主機／帳號的預設密碼，也可依遠端帳號、SSH 設定解析後的主機名稱與 port 設定個別密碼。沒有密碼檔、環境變數密碼、命令列密碼或 keyring 儲存功能。

本機支援 Linux／macOS；macOS 僅有交叉編譯檢查，尚未完成實機測試。遠端需要 Bash、Python 3、sudo，以及允許 Unix socket remote forwarding 的 OpenSSH server。

## 建置

需要 Go 1.23 或更新版本，以及系統 OpenSSH。

```sh
go build -buildvcs=false -o ssh-sudo .
./ssh-sudo --help
```

可選擇使用 Go 的實驗性 [`runtime/secret`](https://pkg.go.dev/runtime/secret) 加強密碼暫存資料的清除。此編譯模式已使用 Go 1.26.2 測試；一般編譯仍相容 Go 1.23。

```sh
GOEXPERIMENT=runtimesecret go build -buildvcs=false -o ssh-sudo .
./ssh-sudo --help
```

help 中的 `runtime/secret protection: true` 表示這個執行檔具備該項保護。需要在編譯時啟用；執行時才設定環境變數不會改變既有執行檔。目前只有 Linux amd64／arm64 提供這項保護；macOS 仍使用原有的明確 buffer 清除。此套件仍是實驗功能，不受 Go 1 相容性承諾保障。

更新執行檔不會替換已在執行的背景代理。若先前已啟動一般版本的代理，請在自己的終端執行 `auth stop`，再重新 login，讓代理也使用新版本。

新增全域預設密碼後，代理協定版本也已更新。舊代理仍在執行時，login／unlock 會要求先執行 `auth stop`，避免把新的設定送給不支援的舊代理。

## 使用介面

以下 `prod` 是你自己的 SSH config 別名。**TODO: VERIFY：在實際目標主機使用前，先於自己的測試主機驗證以下範例。** 本專案的自動測試使用隔離的 `fixture` 主機，不代表已驗證你的正式環境。

```sh
# TODO: VERIFY — 為所有沒有個別設定的主機／帳號提供同一個預設密碼。
./ssh-sudo auth login --default --ttl 30m

# TODO: VERIFY — 有不同密碼的主機，另外設定；會優先使用個別密碼。
./ssh-sudo auth login special-user@special-host --ttl 30m

# TODO: VERIFY — 由你在自己的終端執行，密碼輸入不回顯。
./ssh-sudo auth login prod --ttl 30m

# TODO: VERIFY — Codex 可呼叫的遠端命令。
./ssh-sudo prod 'uptime'
./ssh-sudo prod 'sudo journalctl -u nginx -n 100 --no-pager'
./ssh-sudo prod 'printf hello | sudo cat'

# TODO: VERIFY — 也支援互動式 Bash 登入。
./ssh-sudo prod

# TODO: VERIFY — 自訂連線選項，在 login 與執行時提供同一組選項。
./ssh-sudo auth login -p 2222 -i ~/.ssh/id_ed25519 deploy@server --ttl 30m
./ssh-sudo -p 2222 -i ~/.ssh/id_ed25519 deploy@server 'sudo id'
```

| 指令 | 行為 |
|---|---|
| `auth login [ssh options] host [--ttl 30m]` | 隱藏輸入密碼並授權；預設 15 分鐘，最多 24 小時 |
| `auth unlock [ssh options] host [--ttl 30m]` | 與 login 相同；到期或 lock 後需要重新輸入密碼 |
| `auth login --default [--ttl 30m]` | 設定所有沒有個別設定的主機／帳號使用的預設密碼 |
| `auth unlock --default [--ttl 30m]` | 重新輸入並授權預設密碼 |
| `auth status` | 顯示全域預設、個別授權與鎖定／到期的例外，不顯示密碼 |
| `auth lock [ssh options] host` | 清除該主機的密碼，並禁止對該主機使用預設密碼 |
| `auth lock --default` | 清除預設密碼，保留個別主機設定 |
| `auth lock --all` | 清除全部密碼與個別主機例外 |
| `auth forget [ssh options] host` | 移除該主機的個別設定，允許它使用有效的預設密碼 |
| `auth forget --default` | 清除預設密碼，保留個別主機設定 |
| `auth stop` | 清除全部密碼並結束背景代理 |

`login` 只快取密碼，不會主動連線驗證。密碼錯誤時，每次 sudo 呼叫只會自動提供一次，後續重試會被拒絕。請在自己的終端重新 login 更正密碼。普通命令不需要有效授權；只有 sudo 要求密碼時才查詢代理。

密碼選擇順序是：**個別主機密碼 → 全域預設密碼 → 拒絕提供**。個別主機授權到期或被 lock 後，會保留不含密碼的例外紀錄，阻止自動回退到可能不同的預設密碼。使用 `auth unlock host` 重新授權，或使用 `auth forget host` 移除例外、恢復使用預設密碼。只有預設密碼到期時，仍有效的個別主機密碼可以繼續使用。

## 運作方式與界線

程式呼叫系統 `ssh`，沿用 SSH config、SSH agent、ProxyJump 與主機金鑰驗證。每次工作階段會建立數條 SSH 連線以準備 helper、執行命令和清理；建議 SSH 本身使用金鑰或 SSH agent 驗證。sudo 密碼不會用於 SSH 登入。

遠端的隨機暫存目錄權限為 0700，只包含無密碼的 Python helper 與 Unix socket。PATH 中的 sudo wrapper 使用 sudo 原生 `-A`／`SUDO_ASKPASS` 機制，經專用 SSH socket forwarding 向本機索取密碼。密碼不經原本命令的 stdin；一般管線、二進位輸入、stdout、stderr 與退出碼都會保留。一般輸出即使含有假的 sudo 提示，也不會觸發提供密碼。

本機代理的目錄與 socket 權限分別為 0700／0600。預設使用 `$XDG_RUNTIME_DIR/ssh-sudo`，未設定時使用 `/tmp/ssh-sudo-<uid>`。可用 `SSH_SUDO_RUNTIME_DIR` 指定已存在父目錄中的絕對路徑。目錄不能是 symlink，也不能位於其他使用者可替換的路徑。該目錄只會有 socket、空的鎖檔及工作階段 socket。

到期、lock 或 stop 時會清除代理持有的密碼 buffer。程式會停用 core dump；Linux 另停用 dumpable。Go、Python、作業系統、swap 或休眠可能留下暫時的記憶體副本，並不保證所有副本都能被安全抹除。

啟用 `runtime/secret` 後，密碼輸入與傳送、代理的每次請求，以及每個密碼轉送 worker 都會明確進入獨立的 `secret.Do` 範圍。它在範圍結束時清除使用過的 stack／registers，並在 GC 判定無人引用後清除範圍內的 heap 配置。代理在 TTL 期間仍需持有密碼，因此繼續在到期、替換或 lock 時主動清除。這項機制不涵蓋遠端 Python、SSH／核心中的資料或 swap，也不會隔離同 UID 的程序。

本機同 UID、遠端同帳號與 root 屬於信任範圍。它們可能取得或濫用密碼。授權期限控制後續密碼提供，不會終止已執行的 root 程序，也不會清除遠端 sudo 自己的驗證快取。允許哪些操作仍由 sudoers 決定。

已知相容性限制：

- 絕對路徑 `/usr/bin/sudo`、重設 PATH 的腳本、`sudo -i` 後的環境、巢狀 SSH 不會由 wrapper 自動處理。
- 互動模式使用 `bash --noprofile --norc -i`，不載入個人的 Bash 啟動檔。遠端啟動機制若自行重設環境，也可能繞過 wrapper。
- 不支援 MFA、額外互動挑戰，或自行判斷 `rootpw`／`targetpw` 政策。只支援由你輸入的一個 sudo 密碼。
- 不支援 `sudo -S`／`--stdin` 與 askpass 同時使用。
- 不支援 SSH 的 `-N`、`-f`、`-n`、`-s`、`-W`、`-w`、`-M`、`-O`、`-S`、`-G`、`-Q`、`-V` 模式。連線分享與 RemoteCommand 設定會被關閉，讓密碼通道的期限與這次程序綁定。
- 正常退出會清理遠端 helper；斷網、SIGKILL 或遠端異常可能留下不含密碼的暫存目錄。命令的取消仍受 SSH 與遠端程序行為影響。

## 開發驗證

一般測試包含代理狀態、TTL、目錄權限、協定限制，以及真實 binary／PTY 的隱藏輸入、resize、Ctrl-C、SIGTERM 和終端恢復。需要 Python 3 與可使用 Unix socket／PTY 的執行環境。

```sh
go test ./...
go test -race ./...
go vet ./...
```

完整整合測試會啟動並移除隔離 Docker 容器，使用隨機 SSH 金鑰、固定主機金鑰驗證，以及僅供測試的帳號與密碼。測試容器的 sudo timestamp timeout 為零，確保每個 sudo 都實際走過密碼通道。

```sh
docker build -t ssh-sudo-test:local testdata/sshd
SSH_SUDO_E2E=1 go test -race -tags=integration ./...
```

同樣的測試也可在實驗模式執行；CI 會分別驗證一般版本和實驗版本。

```sh
GOEXPERIMENT=runtimesecret go test -race ./...
GOEXPERIMENT=runtimesecret go vet ./...
GOEXPERIMENT=runtimesecret SSH_SUDO_E2E=1 go test -race -tags=integration ./...
```

這些是開發測試指令；正式環境操作範例仍為待驗證草稿，不是經稽核的部署 runbook。
