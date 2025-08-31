````markdown
# PortcheckR

PortcheckR は、ホストのポート/サービスの到達性を確認して結果を集計し、必要に応じてメールで通知する小さな CLI ツールです。

主な特徴
- 複数の `-P port:PROTO:init` 指定に対応（例: `21:FTP:1`）
- プロトコル別のハンドラ（FTP/SMTP/SMTPS/POP3/POP3S/IMAP/IMAPS/SSH/TELNET/HTTP/HTTPS 等）と TCP フォールバック
- 結果を1つのレポート文字列にまとめて標準出力へ出力
- `-M` を指定すると、NG があった場合にメール送信（`-F/--mail-from`, `-S/--mail-server`, `-X/--mail-auth` で追加設定）
- `--mail-test` を使うと、NG が無くても `-M` がある場合にメール送信（テスト送信）

最小要件
- Rust (toolchain: stable)
- ネットワーク接続（SMTP サーバへ接続する場合）
- ICMP を使う機能は root 権限が必要になることがあります

ビルド

```bash
cargo build --release
```

使い方（例）

- 単純なポートチェックと結果表示:

```bash
./target/release/portcheck -H example.com -T 5 -U MyUnit -P 80:HTTP:1 -P 22:SSH:1
```

- NG があった場合にメール送信（既定のメールサーバは localhost:25）:

```bash
./target/release/portcheck -H host -T 5 -U MyUnit -P 21:FTP:1 -M ops@example.com -S mail.example.com:587 -F portcheck@example.com
```

- メール送信テスト（全て OK でもメールを送る）:

```bash
./target/release/portcheck -H host -T 5 -U MyUnit -P 80:HTTP:1 -M ops@example.com --mail-test
```

貢献
- バグ報告や改善アイデアは Issue を立ててください。Pull Request は歓迎します。

ライセンス
- 本プロジェクトは MIT ライセンスの下で公開されています。詳細は `LICENSE` を参照してください。

````
