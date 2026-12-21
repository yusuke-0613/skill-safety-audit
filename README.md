# Skill Safety Audit

AIエージェント用のskillを、インストールする前に点検するためのskillです。

人気skillの偽コピーにマルウェアが仕込まれ、セキュリティ監査を通過していた事例を受けて作りました。SKILL.mdだけ見ても分からないので、フォルダ内の全ファイル、実行ファイルやDLL、権限、外部通信、秘密情報の扱いまで確認します。

## インストール

```bash
npx skills add yusuke-0613/skill-safety-audit
```

または、このフォルダを、使っているAIツールのskillsフォルダに置いてください。

- Claude Code: `~/.claude/skills/skill-safety-audit/`
- Codex、Cursor、Gemini CLI、GitHub Copilotなど: `~/.agents/skills/skill-safety-audit/`（ツールにより置き場所が異なります）
- Claude.ai / Claudeデスクトップアプリ: コード実行をオンにして、このフォルダをzipのまま Customize > Skills からアップロード
- Muse: 同じ手順をカスタムskillとして登録して利用

そのうえで、AIにこう頼みます。

> このskillを入れる前に、skill-safety-auditで点検して。対象はまだインストールも実行もしないで。

## 判定

- FAIL: 説明できない実行ファイルやDLL、秘密情報の持ち出しなど。入れないでください。
- WARN: スクリプト、外部通信、広い権限など、理由の説明が必要なものがあります。
- 赤信号なし: 点検範囲では問題が見つからなかったという意味で、安全の証明ではありません。

## スキャナーだけ使う場合

Python 3があれば、読み取り専用スキャナー単体でも使えます。対象を実行、インストール、取得することはありません。

```bash
python3 scripts/scan_skill.py <点検したいskillのフォルダ>
```

## 注意

- 点検は、対象skillをskillsフォルダの外に置いた状態で行ってください。
- 更新のたびに再点検してください。前の版が問題なくても、次の版で中身が変わることがあります。
- 初回は、本番のAPIキーや大事なデータがないテスト用フォルダで、コマンド実行前に確認が入るモードで試してください。
