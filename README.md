# upgradelens


[![ci](https://github.com/xuange-hu/upgradelens/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/upgradelens/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/upgradelens/releases/tag/v1)

dependency upgrade risk decomposition。零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd upgradelens
python -m pip install "upgradelens @ git+https://github.com/xuange-hu/upgradelens@v1"
python -m upgradelens --before config/before.json --after config/after.json --meta config/meta.json
python -m upgradelens --before config/before.json --after config/after.json --format json
python -m upgradelens --before config/before.json --after config/after.json --fail-on critical
```

第一条命令输出：

```text
upgradelens report
  packages    : 2 -> 3
  changed     : 2
  findings    : 2
  [critical] UL004 possible typosquat
             evidence: new package requestss is one edit from requests
  [high    ] UL001 major version bump
             evidence: requests: 2.30.0 -> 3.0.0 (major)
  note: metadata is optional; maintainer and license checks require it to be supplied
```

## 设计要点

- Major/minor/patch are parsed as integer tuples; downgrades are checked separately.
- Typosquat detection uses edit distance one against a supplied popular list.
- Maintainer and license checks are opt-in via metadata, avoiding false certainty.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 许可

MIT
