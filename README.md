# 打印作业预检网关（PostScript / PJL）

一个仅依赖 Python 标准库的作业预检网关，用于在作业到达打印机/打印服务器前识别：

- PostScript 设备存储访问：`file`、`deletefile`、`renamefile`、`filenameforall`、`status`、`run`
- 字符串转可执行对象后执行：`cvn`、`cvx`、`exec`
- 字典/别名/重定义隐藏：`def`、`store`、`load`、`get`、`put`、`forceput`、`begin/end`
- 字符串拼接和逐字符构造：`concatstrings`、`string`、`put`
- 十六进制字符串 `<...>`、ASCII85 字符串 `<~...~>`，以及内联 `ASCIIHexDecode` / `ASCII85Decode` 流
- PJL 文件系统命令：`FSDELETE`、`FSUPLOAD`、`FSDOWNLOAD`、`FSDIRLIST`、`FSQUERY`、`FSINIT` 等
- 超大 CAD 矢量作业和嵌入字体作业的低误报、线性扫描

检测结果包含规则号、严重级别、行/列、目标文件名、别名链、编码层和证据片段，便于网关给出拦截原因。

## 快速使用

```bash
# 文本报告；退出码 0=放行，1=拦截
python3 gateway.py /path/to/job.prn

# JSON，便于打印管理系统消费
python3 -m printgateway /path/to/job.prn --json > verdict.json
```

也可以作为库：

```python
from printgateway import preflight_path, preflight_bytes

report = preflight_path("job.prn")
if report.blocked:
    for f in report.block_findings():
        print(f.rule_id, f.line, f.target, f.alias, f.reason)
else:
    ...  # 投递给打印机
```

直接检查字节：

```python
report = preflight_bytes(job_bytes, source_name="spool-123")
print(report.decision, report.to_dict())
```

## 它如何工作

1. **按 UEL（`ESC%-12345X`）分段**，区分 PJL 段和 PostScript 段；识别
   `@PJL ENTER LANGUAGE=POSTSCRIPT` 后的 PS 正文。
2. **PJL 规则扫描**：解析 `@PJL FS*` 命令及 `NAME=` / `VOLUME=`。
3. **C 级能力预筛**：如果一个 PS 段中既没有存储操作符名，也没有
   `cvx/cvn/exec/put/concatstrings/...Decode` 等构造原语，则无需建立符号栈。
   超大 CAD 坐标流通常在这一层以正则线性扫过，不创建海量 Python token 对象。
4. **二进制安全词法分析**：跳过注释，迭代处理长 DSC 注释头，正确处理嵌套括号字符串、Hex、ASCII85、`//immediate-name`、名称、过程块和分隔符；大字符串只保留 mmap 区间并按需解码前缀。
5. **轻量符号执行**：
   - 维护操作数栈和字典栈；
   - 跟踪字符串/名称/操作符/过程/字典/数组/文件过滤器等符号值；
   - 解析 `def/put/store/load/get/forceput` 形成的别名，跟踪数组下标 `get` 与 `forall` 元素流；
   - 模拟 `dup/exch/index/roll/copy`、`concatstrings`、字符 `put/get` 等常见数据流；
   - 过程体定义时只做事务性摘要分析，死代码中的字典重定义不会污染后续判定；真实调用/分支执行时再内联分析；
   - 危险操作符被别名、立即名或动态名称到达时，仍可恢复路径参数和别名。
6. **递归解码执行体**：当可执行字符串/名称/过滤流进入 `exec` 或被按名调用时，
   完整解码并递归扫描解码后的 PostScript；支持多层 Hex/ASCII85 嵌套。
7. **字体/二进制降噪**：嵌入的 Hex/ASCII85 字体数据不会仅因解码内容而被扫描；
   `currentfile eexec ... cleartomark` 加密字体区按数据区跳过，避免随机二进制
   中偶然出现 `file`/`deletefile` 文本导致误拦截。

## 已覆盖的典型逃逸

```postscript
% 1. 直接访问
(0:/other/cache.ps) (r) file

% 2. Hex 构造操作符名：64656c65746566696c65 = deletefile
<64656c65746566696c65> cvn cvx exec

% 3. Hex/ASCII85 隐藏整段程序
<28...66696c65...> cvx exec
<~...~> cvx exec

% 4. 拼接和逐字符构造
<64656c657465> <66696c65> concatstrings cvn cvx exec
/p 4 string def  p 0 102 put ... p cvn cvx exec

% 5. load/get/put/字典别名
/steal /file load def
systemdict /steal systemdict /deletefile get put

% 6. 过程包装 exec
/run-dynamic { exec } def
<66696c65> cvn cvx run-dynamic
```

PJL：

```pjl
@PJL FSDELETE NAME="0:/old-job.ps"
@PJL FSUPLOAD NAME="0:/confidential.ps"
@PJL FSDIRLIST NAME="0:\"
```

## 性能和内存

- 文件路径通过 `mmap` 只读映射，不把整个大作业读入内存。
- 主扫描为线性复杂度；符号栈有上限并只保留最近操作数。
- 名称/短字符串只解码前缀；只有流入 `cvn/exec/concatstrings` 等位置时才进一步解码。
- 默认递归解码上限为 32 MiB / 6 层。超过上限或深度时选择拦截
  （`PS_ENCODED_PAYLOAD_LIMIT`），避免攻击者用超大编码体制造绕过。
- 普通超大 CAD 矢量作业不包含能力标记时，只经过一次快速正则预筛。

## 测试

```bash
python3 -m unittest discover -s tests -v
```

测试覆盖直接操作符、PJL、Hex、ASCII85、拼接、字符构造、字典别名、过程包装、
双层编码、过滤流、超大 CAD 作业、嵌入字体/eexec 二进制和 CLI 退出码。

## 安全边界

这是预检/静态符号分析网关，不是完整 PostScript 解释器。对于依赖复杂循环、
打印机厂商私有操作符、Flate 压缩后动态构造控制流、或 eexec/charstring 加密体
内部的任意逻辑，仍可能需要：

- 增加厂商操作符规则；
- 接入 zlib/Flate 解码；
- 对无法验证的动态执行采用沙箱打印或人工复核。

当前策略对已知存储操作和受支持编码逃逸给出阻断原因；对普通图形、字体和
PJL 作业保持放行。
