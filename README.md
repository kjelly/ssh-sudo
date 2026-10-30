# ssh-sudo

Go 製作的 OpenSSH 包裝程式。讓你在自己的終端輸入一次 sudo 密碼，之後由 Codex 等工具呼叫 `ssh-sudo` 執行遠端命令。

密碼只暫存在本機代理的記憶體。可設定套用所有主機／帳號的預設密碼，也可依遠端帳號、SSH 設定解析後的主機名稱與 port 設定個別密碼。沒有密碼檔、環境變數密碼、命令列密碼或 keyring 儲存功能。

本機支援 Linux／macOS；macOS 僅有交叉編譯檢查，尚未完成實機測試。遠端需要 Bash、Python 3、sudo，以及允許 Unix socket remote forwarding 的 OpenSSH server。

## 下載執行檔

可從 [GitHub Releases](https://github.com/kjelly/ssh-sudo/releases/latest) 下載已編譯的執行檔，不需要安裝 Go 或 Docker。解壓縮後即可執行 `ssh-sudo`；本機仍需安裝 OpenSSH。

| 平台 | 1.0.0 下載 |
|---|---|
| Linux x86-64 | [linux_amd64](https://github.com/kjelly/ssh-sudo/releases/download/v1.0.0/ssh-sudo_1.0.0_linux_amd64.tar.gz) |
| Linux ARM64 | [linux_arm64](https://github.com/kjelly/ssh-sudo/releases/download/v1.0.0/ssh-sudo_1.0.0_linux_arm64.tar.gz) |
| macOS Intel | [darwin_amd64](https://github.com/kjelly/ssh-sudo/releases/download/v1.0.0/ssh-sudo_1.0.0_darwin_amd64.tar.gz) |
| macOS Apple Silicon | [darwin_arm64](https://github.com/kjelly/ssh-sudo/releases/download/v1.0.0/ssh-sudo_1.0.0_darwin_arm64.tar.gz) |

每次 release 附上 [SHA-256 checksums.txt](https://github.com/kjelly/ssh-sudo/releases/download/v1.0.0/checksums.txt)。macOS 尚未完成實機測試，下載的執行檔未經 Apple 簽署或公證。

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

### GoReleaser 跨平台建置與發布

使用 [GoReleaser](https://goreleaser.com/) v2.11.0（與 CI 固定版本一致），設定檔為 `.goreleaser.yaml`。需要 Go 1.23 或更新版本，且 `go` 必須在 `PATH` 中；執行產物仍需要系統 OpenSSH。儲存庫必須設定指向 GitHub 專案的 `origin` remote，GoReleaser 才能通過設定檢查。

```sh
make release-check
make release-build
make release-snapshot
```

`release-check` 驗證設定；`release-build` 產生執行檔；`release-snapshot` 另外產生包含 README 的 `.tar.gz` 與 SHA-256 `checksums.txt`。後兩個命令都會清空並重建 `dist/`，只產生本機 snapshot，不發布 GitHub Release。產物包含 Linux 與 macOS 的 amd64／arm64 四種組合；macOS 的 darwin/amd64 適用 Intel，darwin/arm64 適用 Apple Silicon。macOS 已納入交叉編譯，實機行為仍待驗證。

標準發布會明確停用 `GOEXPERIMENT`，使用既有的 buffer 清除及程序 dump 防護；需要實驗性 `runtime/secret` 時請使用前述 `make build-secret`。GoReleaser 會將版本寫入 `main.version`，可透過 `--version` 查看。

原生 Windows 暫不支援：目前程式依賴 Unix socket、Unix 權限／檔案鎖、`/dev/tty` 與 Unix 程序控制；Windows 交叉編譯尚無法通過。Windows 使用者可在 WSL 內使用對應架構的 Linux 產物與 OpenSSH。

`.github/workflows/release.yml` 會在 PR 與手動執行時檢查設定、執行單元測試並上傳四種 snapshot 壓縮檔及 checksum。發布 GitHub Release（版本 tag 例如 `v1.0.0`）時，會先完成相同檢查，再將四種執行檔壓縮檔與 checksum 上傳至該 Release，接著建置 Linux amd64／arm64 容器映像並推送至 `ghcr.io/kjelly/ssh-sudo`。映像以版本號（例如 `1.0.0`）標記；正式 release 另標記 `latest`。流程使用內建 `GITHUB_TOKEN`，不需要額外 registry 密碼。僅推送 tag 不會觸發發布；需發布對應的 GitHub Release。

### 背景代理版本偵測與更新

更新執行檔後，既有背景代理仍是原先啟動的版本。現在會自動比對 CLI 與代理的版本字串、完整執行檔 SHA-256、通訊協定和 `runtime/secret` 狀態；即使兩者都標示 `dev`，也能辨識不同編譯結果。執行檔身分在程序啟動時固定，之後替換磁碟上的檔案不會改變舊代理回報的版本。畫面只顯示前 12 碼指紋，比對使用完整值。

`./ssh-sudo --version` 顯示目前 CLI 版本；`./ssh-sudo auth status` 同時顯示 CLI／代理版本、代理 PID、啟動時間及授權狀態，版本不一致會提示更新方式。這是本機版本相容性檢查，並不新增同 UID 程序間的安全隔離。

login／unlock 會在讀取密碼前檢查版本；SSH／exec／doctor／session 在建立遠端連線前也會檢查現存代理。版本不一致時回報 `agent_version_mismatch`，要求更新；JSON 執行結果保留這個錯誤類型。沒有代理時，一般不需密碼的遠端命令仍可執行。**偵測版本差異本身不會重啟代理或清除授權。**

以下步驟需要在自己的終端執行。**TODO: VERIFY：你的實際 runtime 目錄／授權狀態尚未驗證；代理替換及重新 login 已使用隔離目錄與合成密碼進行真實 binary／PTY 測試。**

```sh
# TODO: VERIFY — 查看版本與更新提示。
./ssh-sudo --version
./ssh-sudo auth status

# TODO: VERIFY — 一步更新不一致的代理，再隱藏輸入這次預設授權的密碼。
./ssh-sudo auth login --restart-agent --default --ttl 30m

# TODO: VERIFY — 或明確重啟代理，再逐一重新 login。
./ssh-sudo auth restart
./ssh-sudo auth login --default --ttl 30m
```

`auth login`／`auth unlock` 的 `--restart-agent` 只在版本不一致時替換代理；版本一致時沿用原代理。`auth restart` 則明確要求啟動目前執行檔的全新代理。**替換會清除全部主機／預設密碼及鎖定／到期的 host overrides，並中斷既有調查的後續密碼提供。** 原本使用個別密碼或被排除於預設密碼之外的主機，需要重新設定。取消重新輸入密碼也不會恢復舊代理的授權。

協定版本現為 4。無版本資料或舊協定代理也會被辨識為需要更新；`auth status` 與 `auth stop` 保留舊代理的診斷／停止能力。更新指的是使用目前這份執行檔重新啟動代理，不會上網下載程式或搬移舊密碼。

## Coding agent 調查介面

命令樹與各層 help 由 [Cobra](https://github.com/spf13/cobra) 管理。可執行 `./ssh-sudo --help`、`./ssh-sudo ssh --help`、`./ssh-sudo exec --help`、`./ssh-sudo doctor --help`、`./ssh-sudo session --help` 或 `./ssh-sudo auth login --help`，查看用途、選項、預設值與範例；help 不會連線、啟動密碼代理或建立稽核事件。

### SSH 主機名稱與子指令同名

SSH config 的 Host 別名可以叫 `doctor`、`auth`、`exec`、`session`、`ssh` 或 `help`。建議 coding agent 固定使用明確的 `ssh`／`exec` 介面。單獨以子指令名稱開頭時，仍選擇該子指令；Cobra 本身無法猜測你是要呼叫子指令還是同名主機。

以下 `doctor` 代表你在 SSH config 設定的主機別名。**TODO: VERIFY：實際主機操作需自行驗證；同名別名已在隔離 Docker fixture 測試。**

```sh
# TODO: VERIFY — 一般 SSH，也可在 doctor 後省略命令進入互動 shell。
./ssh-sudo ssh doctor 'uptime'
./ssh-sudo -- doctor 'uptime'

# TODO: VERIFY — 結構化執行；doctor 是目的主機。
./ssh-sudo exec --json doctor 'sudo id'

# TODO: VERIFY — 診斷／授權 doctor 主機。
./ssh-sudo doctor --json -- doctor
./ssh-sudo auth login --ttl 30m -- doctor
```

原本的 `./ssh-sudo prod 'uptime'` 簡寫繼續支援。`ssh`／`exec` 的 client options 放在主機前；主機後的 `--help`、`--json`、`-n` 等參數全部交給遠端。SSH 的 `-F`、`-i`、`-o` 等選項值也不會被辨識成子指令。`--` 結束本機選項解析，因此本機選項必須放在它前面，例如 `./ssh-sudo exec --json -F config -- doctor 'uptime'`。`doctor`／`session` 與 `auth` 沒有 argv 遠端命令，未使用 `--` 時仍接受主機後的本機選項。布林選項也接受 `--json=true`／`--json=false`；授權 TTL 可用 `--ttl 30m` 或 `--ttl=30m`。

以下範例中的 `prod` 是目標 SSH 別名。**TODO: VERIFY：正式主機上的操作仍需先在自己的測試主機驗證。** 自動整合測試僅使用隔離的 Docker fixture。

```sh
# TODO: VERIFY — 檢查連線、遠端需求、forwarding 與 sudo 驗證。
./ssh-sudo doctor prod --json

# TODO: VERIFY — 結構化結果；所有 client options 放在 host 前面。
./ssh-sudo exec --json --task-id case-123 --timeout 30s prod 'sudo journalctl -n 50 --no-pager'

# TODO: VERIFY — 同時保存完整結果；檔案權限 0600，已存在的檔案會拒絕使用。
./ssh-sudo exec --json --result-file result.json prod 'sudo id'
```

`doctor` 會實際檢查 SSH、Bash、Python 3、sudo、轉送 socket 的端到端通訊、本機授權狀態，以及 `sudo -k -v`。最後一項會清除這次 sudo 驗證所使用的 timestamp，再驗證憑證；不代表 sudoers 允許執行所有 root 命令。若不需要密碼便能通過 sudo 驗證，缺少本機快取只會顯示 warning。

`exec --json` 的主要欄位為 `schema_version`、`run_id`、`task_id`、`id`、`host`、`target`、`command`、`command_sha256`、`started_at`、`finished_at`、`duration_ms`、`exit_code`、`error_type`、`authorization_source`、`stdout`、`stderr` 與 `audit_path`。需要密碼時，授權來源為 `host` 或 `default`。每個 stream 最多擷取 1 MiB，超過時設定 `stdout_truncated`／`stderr_truncated`；非 UTF-8 資料以 `stdout_base64`／`stderr_base64` 回傳。一般 SSH 串流模式不截斷原始輸出。

常見 `error_type`：`connection_failed`、`connection_timeout`、`ssh_config_failed`、`remote_requirements_missing`、`forwarding_failed`、`authorization_missing`、`authorization_expired`、`authorization_blocked`、`agent_version_mismatch`、`password_retry_refused`、`command_failed`、`execution_timeout`、`canceled`、`session_lost`、`protocol_error`、`audit_failed`。密碼已送出後的非零退出碼通常仍是 `command_failed`，不會猜測它一定是密碼錯誤。

退出碼保留遠端命令的結果；逾時為 124、稽核／結果檔錯誤為 125、取消為 130、連線或準備失敗通常為 255。請同時讀取 `error_type`，避免與命令自行回傳的相同退出碼混淆。

### 多個命令共用連線

`session` 從 stdin 或 `--commands PATH` 讀取 JSONL，每行一個命令，並在 stdout 逐行回傳 JSON 結果。下面是 request 格式，不是 shell 指令：

```jsonl
{"id":"overview","command":"uptime","timeout":"10s"}
{"id":"logs","command":"sudo journalctl -n 50 --no-pager","timeout":"30s"}
{"id":"service","command":"systemctl is-active nginx","timeout":"10s"}
```

```sh
# TODO: VERIFY — investigation.jsonl 使用上面的 JSONL request 格式。
./ssh-sudo session --task-id case-123 --commands investigation.jsonl prod
```

可選 request 欄位包括 `label` 和 `stdin_base64`；後者可提供二進位命令輸入。request 的 `id` 會以 `request_id` 回傳，result 的 `id` 是與 audit 對應的唯一命令 ID。一次 session 共用一條 SSH transport、一組 helper 和密碼通道；**每個命令仍使用新的 shell，工作目錄與環境變數不會跨命令保留**。需要特定目錄時，在命令中明確指定 `cd ...`。

普通命令失敗或逾時後仍會處理下一個 request；transport 或 audit 失敗會停止。EOF 正常結束 session；若有命令／request 失敗，session 最後退出碼為 1。每行 request 上限 2 MiB，每次 session 上限 10,000 個 request。沒有請求時，session timeout 也會計時。

### 逾時與取消

- `--connect-timeout` 預設 10 秒，分別限制 SSH 設定解析／連線階段與遠端 helper 準備階段，包含 ProxyCommand 或驗證卡住的情況。
- `--timeout` 預設每個命令 5 分鐘；`--timeout 0` 明確停用。互動 shell 預設沒有命令逾時。
- `--session-timeout` 預設 30 分鐘，限制 session 的命令處理與等待輸入階段。
- SSH 登入預設使用 BatchMode，避免 coding agent 卡在密碼、主機金鑰確認或金鑰解鎖提示。請先在自己的終端處理 known_hosts／SSH agent；手動使用可指定 `--interactive-auth`。JSON 模式不接受互動登入驗證。
- 逾時或 signal 取消時，會嘗試透過同一條連線要求遠端 supervisor 終止一般命令的 process group。result 的 `cancellation_attempted` 代表已嘗試，不保證升權後或自行脫離的程序已結束。斷網後也無法保證遠端清理完成；不會自動重連並重跑命令。

### 稽核事件

每次調查預設建立私有目錄與 `events.jsonl`。目錄權限 0700、檔案 0600；無法建立或持續寫入稽核記錄時，會拒絕繼續正常執行。位置優先順序：`--audit-dir`、`SSH_SUDO_AUDIT_DIR`、`$XDG_STATE_HOME/ssh-sudo/audit`、`~/.local/state/ssh-sudo/audit`。路徑需要由自己擁有，且不能透過不安全的父目錄被其他使用者替換。

每次 run 的目錄名稱包含時間與隨機 ID。事件包含遞增序號、時間、run／task／command ID、目標帳號、授權來源，以及連線、命令開始／結束、密碼請求／拒絕／送出、取消和調查結束。session 可用 `request.accepted` 對應呼叫端的 request ID。

預設**不保存密碼、stdin、命令輸出、自由文字診斷或原始命令**；命令以 SHA-256 辨識。使用 `--record-command` 才會把原始命令寫進 audit；請避免在命令中放入 token。`--json` 和明確指定的 `--result-file` 會包含原始命令與擷取輸出，應視為可能含敏感資料的結果。

`password.sent` 只表示已寫入密碼通道，不代表 sudo 驗證成功。互動 shell 的稽核記錄是整個 shell 的開始／結束，無法據此宣稱掌握裡面每個程序。互動操作仍可另外交給 trec 錄影。這些本機記錄可被同 UID／root 修改；本版本沒有簽章或獨立的不可變保存服務。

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
| `auth status` | 顯示 CLI／代理版本、更新提示、授權與鎖定／到期例外，不顯示密碼 |
| `auth restart` | 用目前執行檔替換代理，清除全部密碼及主機例外 |
| `auth lock [ssh options] host` | 清除該主機的密碼，並禁止對該主機使用預設密碼 |
| `auth lock --default` | 清除預設密碼，保留個別主機設定 |
| `auth lock --all` | 清除全部密碼與個別主機例外 |
| `auth forget [ssh options] host` | 移除該主機的個別設定，允許它使用有效的預設密碼 |
| `auth forget --default` | 清除預設密碼，保留個別主機設定 |
| `auth stop` | 清除全部密碼並結束背景代理 |

`login` 只快取密碼，不會主動連線驗證。密碼錯誤時，每次 sudo 呼叫只會自動提供一次，後續重試會被拒絕。請在自己的終端重新 login 更正密碼。普通命令不需要有效授權；只有 sudo 要求密碼時才查詢代理。

密碼選擇順序是：**個別主機密碼 → 全域預設密碼 → 拒絕提供**。個別主機授權到期或被 lock 後，會保留不含密碼的例外紀錄，阻止自動回退到可能不同的預設密碼。使用 `auth unlock host` 重新授權，或使用 `auth forget host` 移除例外、恢復使用預設密碼。只有預設密碼到期時，仍有效的個別主機密碼可以繼續使用。

## 運作方式與界線

程式呼叫系統 `ssh`，沿用 SSH config、SSH agent、ProxyJump 與主機金鑰驗證。每次調查建立一個專用的 OpenSSH master，讓 helper 準備、forwarding、命令與清理共用同一條連線；`session` 更可讓多個命令共用該連線。master 關閉後不再保留連線。使用金鑰或 SSH agent 驗證；sudo 密碼不會用於 SSH 登入。

遠端的隨機暫存目錄權限為 0700，包含無 sudo 密碼的 Python helper、Unix socket、執行狀態檔及指令憑證檔。PATH 中的 sudo wrapper 使用 sudo 原生 `-A`／`SUDO_ASKPASS` 機制，經專用 SSH socket forwarding 向本機索取密碼。密碼不經原本命令的 stdin；一般管線、二進位輸入、stdout、stderr 與退出碼都會保留。一般輸出即使含有假的 sudo 提示，也不會觸發提供密碼。

密碼通道預設拒絕提供密碼。每次執行指令時，本機會產生 256-bit 隨機憑證，綁定該條連線、目標主機及指令 ID；遠端請求必須同時符合指令 ID 與憑證才會查詢密碼代理。憑證透過獨立的 SSH stdin 傳送，存放於上述遠端私有目錄中的 0600 `.grant` 暫存檔，不放入命令列或 SSH 除錯輸出；askpass 會讀取此檔案。同一指令可多次呼叫 sudo，但每個 sudo 請求 ID 只提供一次密碼，最多接受 4096 個不同 ID。

指令結束後會撤銷憑證並嘗試刪除暫存檔；取消、指令逾時或上層 session 逾時後也會拒絕後續提供密碼。每次指令的密碼通道最多開放 15 分鐘，即使指令設定不逾時也一樣；實際密碼授權仍受 `auth login` 的 TTL 與 lock 限制。互動 shell 視為一條指令，15 分鐘後新的密碼請求會被拒絕，但 shell 與已執行的程序不會因此結束。session 等待下一條指令期間不提供密碼，上一條指令的憑證不能用於下一條指令。

本機代理的目錄與 socket 權限分別為 0700／0600。預設使用 `$XDG_RUNTIME_DIR/ssh-sudo`，未設定時使用 `/tmp/ssh-sudo-<uid>`。可用 `SSH_SUDO_RUNTIME_DIR` 指定已存在父目錄中的絕對路徑。目錄不能是 symlink，也不能位於其他使用者可替換的路徑。該目錄只會有 socket、空的鎖檔及工作階段 socket。

到期、lock 或 stop 時會清除代理持有的密碼 buffer。程式會停用 core dump；Linux 另停用 dumpable。Go、Python、作業系統、swap 或休眠可能留下暫時的記憶體副本，並不保證所有副本都能被安全抹除。

啟用 `runtime/secret` 後，密碼輸入與傳送、代理的每次請求，以及每個密碼轉送 worker 都會明確進入獨立的 `secret.Do` 範圍。它在範圍結束時清除使用過的 stack／registers，並在 GC 判定無人引用後清除範圍內的 heap 配置。代理在 TTL 期間仍需持有密碼，因此繼續在到期、替換或 lock 時主動清除。這項機制不涵蓋遠端 Python、SSH／核心中的資料或 swap，也不會隔離同 UID 的程序。

本機上以相同 UID 執行的程序、遠端上以 SSH 登入帳號執行的程序，以及兩端的 root 都屬於信任範圍。這與兩台主機的 UID 數字是否相同無關。它們可能取得或濫用密碼；指令憑證只能縮小通道的使用範圍，不能隔離同帳號程序，也不會驗證遠端實際執行的程式與參數。遠端同帳號或 root 仍可能讀取憑證檔並冒用有效請求，本機同 UID 程序也可能直接存取代理。授權期限控制後續密碼提供，不會終止已執行的 root 程序，也不會清除遠端 sudo 自己的驗證快取。允許哪些操作仍由 sudoers 決定。

已知相容性限制：

- 絕對路徑 `/usr/bin/sudo`、重設 PATH 的腳本、`sudo -i` 後的環境、巢狀 SSH 不會由 wrapper 自動處理。
- 互動模式使用 `bash --noprofile --norc -i`，不載入個人的 Bash 啟動檔。遠端啟動機制若自行重設環境，也可能繞過 wrapper。
- 不支援 MFA、額外互動挑戰，或自行判斷 `rootpw`／`targetpw` 政策。只支援由你輸入的一個 sudo 密碼。
- 不支援 `sudo -S`／`--stdin` 與 askpass 同時使用。
- 不支援由使用者直接指定 SSH 的 `-N`、`-f`、`-n`、`-s`、`-W`、`-w`、`-M`、`-O`、`-S`、`-G`、`-Q`、`-V` 模式。ControlMaster／ControlPath 由程式管理，RemoteCommand 和 PermitLocalCommand 設定會被關閉，讓命令與密碼通道的期限與這次程序綁定。
- 正常退出會清理遠端 helper；斷網、SIGKILL 或遠端異常可能留下不含密碼的暫存目錄。命令的取消仍受 SSH 與遠端程序行為影響。

## 開發驗證

一般測試包含 Cobra 分派、各層 help、主機／遠端 argv 邊界、代理狀態、TTL、授權錯誤分類、目錄權限、audit 敏感資料排除、輸出上限、子程序逾時、協定限制，以及真實 binary／PTY 的隱藏輸入、resize、Ctrl-C、SIGTERM 和終端恢復。需要 Python 3 與可使用 Unix socket／PTY 的執行環境。

```sh
go test ./...
go test -race ./...
go vet ./...
```

完整整合測試會啟動並移除隔離 Docker 容器，使用隨機 SSH 金鑰、固定主機金鑰驗證，以及僅供測試的帳號與密碼。測試容器的 sudo timestamp timeout 為零，確保每個 sudo 都實際走過密碼通道。新增的 doctor／結果／audit／timeout／session 測試會檢查真實 SSH server 的登入紀錄，確認多個命令僅建立一條連線，並驗證逾時後可繼續下一個命令。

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
