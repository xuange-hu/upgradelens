# upgradelens

dependency upgrade risk decomposition。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd upgradelens
python -m pip install -e .
python -m upgradelens --before config/before.json --after config/after.json --meta config/meta.json
python -m upgradelens --before config/before.json --after config/after.json --format json
python -m upgradelens --before config/before.json --after config/after.json --fail-on critical
```

## 设计要点

- Major/minor/patch are parsed as integer tuples; downgrades are checked separately.
- Typosquat detection uses edit distance one against a supplied popular list.
- Maintainer and license checks are opt-in via metadata, avoiding false certainty.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制退出码；`none` 恒为 0。

## 许可

MIT
