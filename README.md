# 打印作业预检网关（ps_gateway）

集中接收工作站打印作业的网关侧静态安全扫描器。在作业送往打印机**之前**解析
PJL 头与 PostScript 程序，识别并拦截所有访问设备存储的操作，杜绝利用 PostScript
文件操作符读取打印机磁盘上他人缓存文档的事故。

## 它拦什么

### PostScript 层（符号执行）

| 操作符 | 含义 | 规则 |
|---|---|---|
| `file` | 打开设备文件 | `fs-open` |
| `deletefile` | 删除设备文件 | `fs-delete` |
| `renamefile` | 重命名设备文件 | `fs-rename` |
| `filenameforall` | 枚举设备文件（目录遍历） | `fs-enumerate` |
| `status` | 探测文件/文件系统状态 | `fs-status` |
| `setfileposition`/`fileposition` | 文件随机定位 | `fs-seek` |
| `run` | 从设备加载并执行程序 | `fs-run` |
| 句柄上的 `readline`/`readstring`/`writestring`/`filter`… | 实际读写 | `fs-handle-io` / `fs-handle-filter` |
| `startjob`/`exitserver` | 脱离作业沙箱 | `server-control`（默认可疑拦截） |

### 对抗的混淆手法

1. **字典重定义操作符名**：`/f /file def … f` —— 引擎追踪字典栈里的名称别名，
   拦截原因里还原完整别名链（`file -> a -> b`）。`put`/`store`/活动字典 `begin`
   等所有写入路径都覆盖。
2. **字符串转可执行对象**：`(…) cvx exec` —— 对字符串内容重新词法分析并在当前
   字典环境下解释，因此藏在字符串里的 `file` 一样被追到。
3. **十六进制 / ASCII85 编码**：`<hex>` 与 `<~ … ~>` 在词法层直接解码成明文；
   `ASCIIHexDecode`/`ASCII85Decode`/`FlateDecode` 过滤器在引擎层即时还原载荷，
   支持多层嵌套（hex 套 a85 等）。
4. **字符串拼接隐藏**：`concat`、`getinterval`、`search` 等产生的合成字符串在
   `cvx exec` 时同样被解析。
5. **动态/控制流包裹**：`repeat`/`for`/`forall`/`loop`/`if`/`ifelse`/`stopped`，
   条件无法静态判断时对两个分支做过近似；循环有展开上限并记录。
6. **二进制载荷**：`cvx exec` 的字符串可打印率过低时判为隐藏的二进制载荷。
7. **`eexec` 加密字体段**：按 Type1 字体结构掩码跳过（正常字体也有），保留偏移。

### PJL 层

`FSQUERY`/`FSDIRLIST`/`FSDELETE`/`FSUPLOAD`/`FSDOWNLOAD`/`FSINIT`/`FSMKDIR`/
`FSRMDIR`/`FSAPPEND` 等全部 FS 命令；`INFO FILESYS` 类查询；`SET`/`RDYMSG` 中
携带设备路径（`0:\`、`%disk%` 等）；藏在 `REMARK` 注释里的 FS 命令也识别。
大小写、多余空白、引号均做规范化，防绕过。

## 为什么正常作业能放行

- **CAD 超大矢量图**：`moveto/lineto/curveto/stroke/setrgbcolor` 等数百个绘图
  操作符按无副作用建模，只维持栈平衡，不产生告警。
- **嵌入字体**：`findfont/definefont/scalefont/selectfont`、`currentfile filter`
  字体流、`eexec` 加密段都视为干净。句柄污染追踪区分 `currentfile`/过滤器来源
  （干净）与 `file`/`run` 来源（污染），只有污染句柄上的读写才命中。
- 默认 fail-closed：无法静态消解的动态执行、超步数、未知格式默认拦截，可用
  Policy/CLI 放宽。

## 用法

命令行（退出码 0=放行，1=拦截，2=用法错误）：

```bash
python3 -m ps_gateway job.ps            # 人读输出
python3 -m ps_gateway job.ps --json     # 结构化结果
cat job.ps | python3 -m ps_gateway      # 标准输入
```

库调用：

```python
from ps_gateway import scan_job, Policy

result = scan_job(job_bytes)
if result.verdict == "block":
    reject(job_id, reasons=result.reasons)
```

`ScanResult` 含 `verdict`、`reasons`（中文拦截原因）、`pjl_findings`、
`ps_findings`（每条带规则名、字节偏移、行号、别名链、文件名等 detail）、
`stats`（token 数、eexec 区域、跳过的二进制字节、执行步数、耗时）。

## 架构

```
ps_gateway/
  lexer.py    词法分析：hex/ASCII85 解码、eexec 掩码、二进制重同步
  values.py   符号执行的抽象值（字符串/名称/操作符/过程/字典/文件句柄）
  engine.py   轻量符号执行：操作数栈 + 字典栈 + 别名链 + 句柄污染 + 控制流
  pjl.py      PJL 行解析与 FS 命令规则
  scanner.py  编排：分段、作业类型识别、判定汇总、统计
  cli.py      命令行入口
```

设计取舍：这是**面向安全判定的轻量符号执行**，不是完整 PostScript 解释器。
不追求还原所有数值计算，只追踪与"能否触达设备存储"相关的值（字符串内容、
名称别名、可执行性、句柄来源）。未显式建模的标准操作符按 arity 维持栈平衡，
未知名称按系统内置操作符处理以避免对正常作业误报。

## 已知边界

- Type42 字体的 sfnts 二进制段按启发式重同步跳过（best-effort）。
- 运行期经复杂数值运算逐字节构造、且无法静态还原的文件名，会在动态执行/句柄
  使用处以 fail-closed 拦截，而不是放行。
- PCL/PDF 作业识别类型后不进入 PS 引擎；本工具聚焦 PJL+PostScript 威胁面。

## 测试

```bash
python3 -I -m unittest discover -s tests
```

84 个用例，覆盖全部混淆攻击链、PJL 绕过、正常 CAD/字体放行、CLI 与端到端判定。
`samples/` 下有接近生产形态的攻击样本与 2.5MB 级 CAD 样本可供手工验证。
