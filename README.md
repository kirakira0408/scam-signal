# 🛡️ Scam Signal 诈骗信号

贴上可疑的 WhatsApp / SMS，马上知道哪里有问题、为什么、下一步怎么做。
支持 **中文 / English / Bahasa Melayu**。纯前端，**信息不离开手机**。

**Live demo：** https://kirakira0408.github.io/scam-signal/ — 打开就能用，不用 login。
**Source：** https://github.com/kirakira0408/scam-signal

## Hackathon 声明（Signal in the Noise）

| 项目 | 说明 |
|---|---|
| **Starter code** | 没有。所有代码都是比赛期间从零写的。 |
| **Libraries / frameworks** | 没有第三方库。纯 HTML + CSS + 原生 JavaScript。只用浏览器自带 API（Web Share、Clipboard、SpeechSynthesis）。本地开发服务器 `serve.js` 和测试只用 Node.js 内置模块（`http`、`fs`、`path`、`assert`）。 |
| **AI tools** | **Claude Code（Anthropic）**：用来生成规则引擎、界面、三语文案、测试和这份 README。团队负责定题目和需求、审核输出，并在浏览器里实际测试。 |
| **Kiro** | 没有使用。 |
| **Sample data** | `js/i18n.js` 里的 6 条 demo 信息全部是虚构的，没有真人资料。出现的银行或快递名称只用来示范冒充手法，链接都是假的。 |
| **测试环境** | 只在本地浏览器和自己的部署上测试，没有连接任何真实服务。 |

## 怎么跑

```powershell
node serve.js        # 打开 http://localhost:5173
node tests/rules.test.js
```

不需要 npm install，没有任何依赖。也可以把整个 folder 丢到 GitHub Pages / Netlify 直接上线。

## 文件结构

| 文件 | 作用 |
|---|---|
| `js/rules.js` | 规则引擎：关键词 + 链接分析 → 分数 → 红/黄/绿；`actionsFor()` 决定下一步建议 |
| `js/i18n.js` | 所有文案（三语）+ demo 例子 |
| `js/app.js` | 界面：高亮、解释、转发给家人、读出来、长辈模式 |
| `css/style.css` | 样式（自动深色模式、长辈模式大字） |
| `tests/rules.test.js` | 21 个测试：例子判断、"不要分享 TAC" 不误报、三语文案齐全 |

## 三步：Spot → Understand → Respond

1. **Spot** 高亮 13 类信号：可疑链接、索取 OTP/TAC、个人资料、叫你保密、装 APK、恐吓、"我换号码了"、兼职/投资、中奖、催促、要钱、冒充机构、转去别的渠道。
2. **Understand** 每个信号一句白话解释。链接会细分原因：短网址、假扮银行（例如 `maybank2u-verify.xyz`）、可疑结尾、http、APK、IP 地址、punycode。
3. **Respond** 按信号给步骤：不要点链接、不给 TAC、自己打给银行、Semak Mule 查户口、**拨打 997 (NSRC)**。

### 评分逻辑（rules.js）
- 每类信号有权重（OTP 45、APK 35、兼职 35、保密 30 …），同类多个关键词每个 +5（最多 +15）。
- 要 OTP + 任何其他信号 → 额外 +20。
- **≥60 红 / ≥30 黄 / 其余绿**。
- 防误报：真银行常写 "Never share your TAC / Jangan kongsi TAC / 请勿透露验证码"，OTP 前面有否定词就不算。
- 官方网址（`*.gov.my`、银行官网）只给很低分。

## Creativity：长辈模式
- 打开开关 → 超大红黄绿灯 + 一句话结论 + 三个大按钮：**📤 发给家人**、**📞 拨打 997**、**🔊 读给我听**。
- 详细说明默认收起，按一下才展开，避免信息太多。
- "发给家人"：手机用系统分享面板（可直接选 WhatsApp），电脑用 `wa.me` 预填文字。文字包含结果、信号和原信息摘录。
- 贴上信息就自动检查，少一步操作。

## Demo 稿（2 分钟）
1. 讲痛点：长辈收到 "Akaun dibekukan…" 不知道真假。
2. 点「银行冻结 (BM)」→ 红灯，高亮 `kod TAC`、假 Maybank 链接，解释为什么。
3. 切换语言 中文 ↔ BM，同一结果即时变语言。
4. 打开 **长辈模式**，点「"妈，我换号码了"」→ 大红灯 → 按 **发给家人**。
5. 点「正常信息」→ 绿灯，证明不是什么都报警。
6. 收尾：纯前端、零上传、离线可用；规则透明，评审能看得懂为什么。

## 下一步（有时间再做）
- [ ] PWA（manifest + service worker）→ 加到主屏幕、完全离线
- [ ] Android "分享到 Scam Signal"（Web Share Target），在 WhatsApp 长按信息直接分享进来
- [ ] 截图 OCR（Tesseract.js，仍在本地跑）
- [ ] 收集更多真实诈骗样本调权重；加 Tamil
- [ ] 电话号码检查：一键打开 Semak Mule

> 本工具只是辅助判断，不能保证 100% 准确。紧急情况请拨打 997（NSRC）并联系你的银行。
