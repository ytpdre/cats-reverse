# cats-reverse · 宠爱天使原版 Win32 零 Token 逆向流水线

全部操作在 GitHub Actions runner 内完成：侦察、反编译、库函数降噪、报告发布，本地不需要装任何逆向环境，也不需要 root。

站点：https://ytpdre.github.io/cats-reverse/

## 五阶段漏斗

| 阶段 | 做什么 | Token 成本 |
| --- | --- | --- |
| 1 侦察 | DIE CLI 指纹、PE 头/资源/版本信息/导入表、ASCII+UTF-16 字符串、敏感 Win32 API 锚点 | 0 |
| 2 反编译 | Ghidra Headless 全函数伪 C、调用图、交叉引用 | 0 |
| 3 降噪 | FID/库函数标记、字符串与 API 锚点挂到函数摘要、LIBRARY 函数体裁剪 | 0 |
| 4 语义 | 自底向上按调用图逐层摘要，输入压缩为控制流+常量+API 引用，强制 JSON 输出 | 极低 |
| 5 发布 | 静态报告站 → Pages，AtomGit 镜像 | 0 |

第 1–3 阶段与第 5 阶段在本仓库 workflow 中全自动完成。第 4 阶段只在需要语义摘要时按需接入模型，输入已经是裁剪后的函数切片，不是整个二进制。

## 放目标二进制

两种方式，任选：

1. 放到仓库 `target/` 目录（小于 100MB 的 exe/dll，或把压缩包解到该目录）。
2. 更推荐：在 Releases 里新建 tag（如 `target-1`）上传 exe/zip，然后在 Actions 页面手动运行 `reverse` workflow，把 tag 填进 `target_tag` 输入框。大文件不进 git 历史。

没有目标时 workflow 仍会跑通，产出"待导入目标"的引导页，不会报红。

## 手动触发

Actions → reverse → Run workflow，可选参数：

- `target_tag`：release tag，runner 会下载该 tag 全部资产并解包到 `target/`
- `max_funcs`：伪码导出的函数上限（默认 800，按被调用次数排序取热点）
- `skip_ghidra`：只跑侦察，不下载 Ghidra

## 产物

- `report/detect.json`：指纹、PE 结构、导入表、版本信息、字符串统计
- `report/ghidra.json`：函数清单（名称/地址/是否库函数/调用关系/字符串与 API 引用/伪码切片）
- `site/`：静态报告站，含函数检索、调用图邻接表、字符串搜索、导入表
- release：每次运行把 `report/` 打包为 `cats-reverse-report-<sha>.zip` 附到 tag

## 说明

- 原软件依赖腾讯 QQ 宠物社区，2018 年停运，联网与活动逻辑无法真实复现；逆向目标是把客户端业务逻辑、界面控件与本地行为还原清楚，用于 Web 版功能对齐。
- 只做本地静态分析，不涉及任何在线服务绕过。