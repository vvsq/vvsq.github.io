---
layout: post
title: "[ISCC2026]-twta_recorder-VEH+VM"
subtitle: "从VEH到复杂VM"
date: 2026-12-04 19:30:00 +0800
author: "vvsq"
tags: [CTF, 逆向]
---



比赛时并没有这么好用的智能体来写脚本和看代码，现在配合ai一步步的复现流程

### 初步分析

程序无壳，进来，sub_140001A60知道是格式

![image-20261203202458619](/img/posts/image-20261203202458619.png)

v5获取了一千多字节的数组，每24字节传入sub_140002050

![image-20261203202551989](/img/posts/image-20261203202551989.png)

由windows异常处理机制可知，RaiseException主动调用触发软件异常进入Handler逻辑

但是现在还没见到明显的加解密与校验逻辑，调试看看

输入
ISCC{aaaaaaaaaaaaaaaaaaaaaaaaaa}
调试

发现调试到如图位置，程序会跳到别的地方

![image-20261203201853113](/img/posts/image-20261203201853113.png)

调试器单步会产生0x80000001 = STATUS_SINGLE_STEP

在ida左边很明显能看到TLS和Handler这两个符号，点进去看

![image-20261203202043487](/img/posts/image-20261203202043487.png)

![image-20261203202054004](/img/posts/image-20261203202054004.png)

也就是说如果调试器单步执行就会跳到这个逻辑，给word_140020AA8这里的变量+1，可以命名为count_danbu

当然Handler的下面还有别的逻辑，

![image-20261203203852444](/img/posts/image-20261203203852444.png)

进入的条件是ExceptionCode落在 `0xE0425400 ~ 0xE04254FF` 这个 256 字节的区间内（自定义异常码），且异常带了4个参数

四个参数分别存到60，64，68，6C四个变量里面，命名为arg1-4，然后下面保存寄存器现场

伪代码看不清楚这里做了什么，可以看看汇编

![image-20261203205122569](/img/posts/image-20261203205122569.png)

在上面mov     rdx, [r9+98h]把rsp赋值给rdx，然后这里rdx-8，并把rip(汇编里面的r8)传过去——注意这里的rip并不是cpu运行的rip而是CONTEXT结构体的字段，当然现在并不知道构造这个拿来干嘛，可以直接看下面的函数sub_140001FD0

传入了v7+3，相当于之前循环62次，每次传入24字节那个地方a1 + 3的值

![image-20261203205904910](/img/posts/image-20261203205904910.png)

![image-20261203210025080](/img/posts/image-20261203210025080.png)

a1 + 3这里看到由两种情况1和2，其他值传入sub_140002000（这伪代码看着像先传入sub_140002000再判断a1 == 2）

点击第一个

![image-20261203210120459](/img/posts/image-20261203210120459.png)

伪代码传参显示比较难看，先一路点进去

![image-20261203211219417](/img/posts/image-20261203211219417.png)

![image-20261203212831388](/img/posts/image-20261203212831388.png)

只能说非常乱，大致能猜出是校验逻辑，跳到下面sub_140001480

![image-20261203212841005](/img/posts/image-20261203212841005.png)

能看出是vm

![image-20261203213320942](/img/posts/image-20261203213320942.png)

case 5这里存在校验逻辑

r11b = 实际算出的值（由输入字符经复杂处理而来）
al = 期望值

可以试试调试获取预期值

![image-20261203213545178](/img/posts/image-20261203213545178.png)

依旧是输入ISCC{aaaaaaaaaaaaaaaaaaaaaaaaaa}调试

发现x64dbg根本断不到那里——给调试器设置忽略异常看看

![image-20261203215850225](/img/posts/image-20261203215850225.png)

这里AI分析出是需要单步调试，才能进入执行逻辑

![image-20261203221535860](/img/posts/image-20261203221535860.png)

因为这里会校验是否单步执行

断点如下

```
0x1400020A4 单步断点记录点，程序会判断是否已经单步
0x1400015FC VM比较逻辑
```

但是很遗憾，校验那里比对的的并不是明文flag，还需要手动逆向

### 详细分析

到这里只知道程序大概结构，需要对程序的进行深入分析，输入ISCC{aaaaaaaaaaaaaaaaaaaaaaaaaa}开始跟踪

输入的指针被存到下面的my_input变量

![image-20261204195148136](/img/posts/image-20261204195148136.png)

![image-20261204195444818](/img/posts/image-20261204195444818.png)

![image-20261204195534259](/img/posts/image-20261204195534259.png)

接下来sub_140002050的循环——这个函数用的数据都是来自140015420（固定的1488字节数据）

Handler是怎么被触发的呢

![image-20261204201314216](/img/posts/image-20261204201314216.png)

看到ida左边的TLS回调函数，RaiseException在代码中主动抛出一个软件异常，一旦调用，Windows 的异常分发机制就会启动，并调用当前线程上下文中注册的异常处理器

在 TlsCallback_0 中通过 AddVectoredExceptionHandler注册的 Handler`函数，正是一个 VEH（向量化异常处理器）。VEH 的特点是在异常发生的第一时间被调用

可以把140015420处的数据理解为opcode

接下来直接看Handler具体怎么处理的（和之前一样，直接往下拉到sub_140001FD0，根据v7 + 3的值传入不同的参数），

![image-20261204202418507](/img/posts/image-20261204202418507.png)

dword_140020A70查找交叉引用知道是存入的是异常码，a1 - 0x1FBDABFF 不是减法，-0x1FBDABFF 的 32 位补码是 0xE0425401，所以这句等价于 g_exc_code == 0xE0425401 + mode

也就是mode 0 对应 0xE0425401，之后可以写个脚本提取出来看

![image-20261204202909749](/img/posts/image-20261204202909749.png)

a1是unk_140020A40地址的东西，此时并不知道是什么，看交叉引用

![image-20261204203151765](/img/posts/image-20261204203151765.png)

![image-20261204203209649](/img/posts/image-20261204203209649.png)

![image-20261204203522983](/img/posts/image-20261204203522983.png)

unk_140020A40通过之前调试知道只存了输入的指针，但是后面还有一些地方存别的标识——上面的图片可知，如果单步异常被捕捉，就给a1 + 22的地方赋值1，刚好对应上sub_1400021C0里面判断用的

下面的异或合成了三个东西，a2是异常码，a1+23是sub_140002250（单步异常处理函数）的key

```
v10 = (code & 0xFF) ^ session.key ^ (0x12 + mode)
```

a1+之类看起来非常麻烦，可以构造结构体总结已有成果，也方便看，armed_entry是每轮循环的24字节的块，ctx是输入，reject判断程序有没有执行单步

```
struct session {          // 0x140020A40
    void    *ctx;         // +0x00
    void    *armed_entry; // +0x08
    uint16_t arm_try;     // +0x10
    uint16_t cmp_cnt;     // +0x12
    uint16_t reject;      // +0x14
    uint8_t  armed_flag;  // +0x16
    uint8_t  key;         // +0x17
};
```

![image-20261204205009181](/img/posts/image-20261204205009181.png)

现在可能好看了一点？传入sub_140001B40的参数是是输入的指针、每轮循环24字节的块和算好的key

sub_140001B40是一堆校验，慢慢看

![image-20261204210627262](/img/posts/image-20261204210627262.png)

开头做一些校验，key要和某个固定值一样，sub_1400013F0对24字节块运算，结果存v21（v7）。后面统一给这24字节分四块命名为f[0-3]

sub_140001A30通过v21结果查表，表如下

```
.rdata:0000000140016038 off_140016038   dq offset aSumRotate    ; DATA XREF: sub_140001A30+A↑o
.rdata:0000000140016038                                         ; "sum-rotate"
.rdata:0000000140016040                 dq offset aPackMix      ; "pack-mix"
.rdata:0000000140016048                 dq offset aRotateAdd    ; "rotate-add"
.rdata:0000000140016050                 dq offset aXorSum       ; "xor-sum"
```

查到就统计给input_ptr[48]。v8 = *(armed_entry + 2);取出type（24字节块的某个值），根据不同值做操作

type==1时，判断五个条件

f[0]==1，标记类，f[1]=='TWAT'，BYTE1(f0) == entry->id，BYTE2(f0) < 26，input_ptr + BYTE2(v7) + 52 == 0（该位置还没被占，下面对其赋值）

可以得到f0布局是0x00_CC_BB_01：BB 是 id（写 map 的下标），CC 是字符位置（map 的值）——下面会有具体使用



type==其他时，

![image-20261204212627384](/img/posts/image-20261204212627384.png)

if判断五个条件，同理，HIBYTE(f0) == 0xD2，BYTE2(f0) == type，BYTE1(f0) == entry->id，(f0 & 0xFF) == 12，len <= 0xCC

此时f[0] 布局：0xD2_tt_ii_0C → tt=type、ii=id、0x0C=12

下面对其他三个dword（f[1-3]）按小端逐字节写入input_ptr某块地方

注意这里有个细节，v9和v12都根据v8的值取了两块不同的地方，伪代码并没有明显的ifelse区分

```
① v9 = (type-2) + 265   ⇒ word 下标 ⇒ 字节 = 0x212 + 2*(type-2)
   type=2 → 0x212 (lenA)，type=3 → 0x214 (lenB)        ← 两个长度

② v12 = 108*(type-2)    ⇒ word 下标 ⇒ 字节 = 0xD8*(type-2)
   49*2 = 98 = 0x62
   所以目标 = ctx + 0x62 + 0xD8*(type-2) + len          ← 两个缓冲
```



之后是记录数值

如果id = 43 或 55执行vm，传入也是输入指针和0或1（根据id判断）解引用，解引用相当于上面分析出来的id字段

开头的变量先命名

```
v4涉及自增——指令指针pc
v4和v8比对——指令长度len
v14在switch中——opcode
由于传进去的id只有0和1两个值，v9可以是两块不同区域（基址）——prog
运算操作等号左边为acc，右边v10为栈顶
```

![image-20261204220905454](/img/posts/image-20261204220905454.png)

然后看每个case

![image-20261204220922982](/img/posts/image-20261204220922982.png)

![image-20261204221212243](/img/posts/image-20261204221212243.png)

![image-20261204221228807](/img/posts/image-20261204221228807.png)

0：acc赋值
1：top赋值
2：acc ^= top
3：acc += top
4：acc = rotl8(acc, prog[0x62+pc++])
5：v20判断acc == prog[0x62+pc++]
6：rotl8
7：取值+判断
8：while (prog[0x62+pc] == 0) if (++pc >= len) return 1;
9：t = acc; acc = top; top = t;
10：对输入进行运算

现在大致逻辑都有了可以一步步写解析器，整个程序没有明显的密码算法和密文，只是输入，然后校验，可以用z3求解器约束求解

### 解题脚本

先提取数据吧

```
import idapro

WORK = r"C:\Users\lenovo\Desktop\work\chall.exe"
idapro.open_database(WORK, run_auto_analysis=False)

import ida_bytes

start = 0x140015420
end   = 0x1400159EF
size  = end - start + 1

data = ida_bytes.get_bytes(start, size)
print("长度:", len(data))
print(data.hex())
```

然后拆分成62个结构体，每块24字节，对4个dword运算处理，处理见sub_1400013F0

```
raw = ida_bytes.get_bytes(0x140015420, 62 * 24)


def rotl32(v, n):
    n &= 31
    return ((v << n) | (v >> ((32 - n) & 31))) & M32

def frame_mix(eid, ck1, tag, i):          # sub_140001970
    v5 = ((270549121 * tag) ^ (ck1 << 11)) & M32
    v7 = ((2135587861 * i) ^ (73244475 * eid) ^ v5 ^ 0x9E3779B9) & M32
    return rotl32(v7, (eid + 3 * i + tag) & 31)

ents = []
for i in range(62):
    eid, typ, tag, ck1, _ck2 = struct.unpack_from("<HBBHH", raw, i * 24)
    r = struct.unpack_from("<4I", raw, i * 24 + 8)
    f = [r[k] ^ frame_mix(eid, ck1, tag, k) for k in range(4)]
    ents.append((eid, typ, tag, f))
```

然后是置换表和两段字节码sub_140001B40

```
mp   = [None] * 26
used = [0] * 26
prog = {2: bytearray(), 3: bytearray()}
cur  = 0
for eid, typ, tag, f in ents:
    if eid != cur or tag != typ:          # 游标门 + 干扰项
        continue
    if typ == 1:                          # 0x00_CC_BB_01
        pos = (f[0] >> 16) & 0xFF
        if pos >= 26 or used[pos]:
            continue
        mp[eid] = pos
        used[pos] = 1
    else:                                 # 0xD2_tt_ii_0C → 追加 12 字节
        prog[typ] += struct.pack("<3I", f[1], f[2], f[3])
    cur += 1
progA, progB = bytes(prog[2]), bytes(prog[3])
```

接下来是写vm解析器

```
OP = [0xA6, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5, 0x86, 0x97, 0x78, 0x69]

def dec(b, state, key):
    v = b ^ key
    if v == 0x4B:
        return 9 if (state & 1) else 10   # 唯一随 state 分叉的值
    if v == 0x5C:
        return 10
    return OP.index(v) if v in OP else -1

def rotl8(x, n):
    n &= 7
    return ((x << n) | (x >> ((8 - n) & 7))) & 0xFF

def run_vm(prog, key, cred, seed):
    c = prog
    R0 = R1 = R2 = R3 = 0
    R3 = seed & 1
    ok = ip = hits = 0
    for _ in range(256):
        if ip >= len(c):
            return 0, hits, seed
        op = dec(c[ip], R3, key)
        ip += 1
        if op == 0:                                    # R0 = in[mp[imm]]
            R0 = cred[mp[c[ip]]]; ip += 1
        elif op == 1:                                  # R1 = imm
            R1 = c[ip]; ip += 1
        elif op == 2:
            R0 ^= R1
        elif op == 3:
            R0 = (R0 + R1) & 0xFF
        elif op == 4:
            R0 = rotl8(R0, c[ip]); ip += 1
        elif op == 5:                                  # cmp R0, imm
            ok = 1 if R0 == c[ip] else 0
            ip += 1
            hits += 1
            if not ok:
                return 0, hits, seed
        elif op == 6:
            if not ok:
                return 0, hits, seed
            seed = rotl8(R2 ^ seed, 1)
        elif op == 7:
            n = c[ip]; ip += 1
            if n == 0 or not ok or n > len(c) - ip:
                return 0, hits, seed
            ip += n
        elif op == 8:
            return (1 if all(b == 0 for b in c[ip:]) else 0), hits, seed
        elif op == 9:
            R0, R1 = R1, R0
        elif op == 10:                                 # 混合
            i1, i2, i3 = c[ip], c[ip + 1], c[ip + 2]
            ip += 3
            a, b = cred[mp[i1]], cred[mp[i2]]
            R2 = ((rotl8(R0, 1) ^ b) + (rotl8(a, 3) ^ R0)) & 0xFF
            if R3:
                R2 ^= rotl8(b, 2)
            R0 = (rotl8(((R0 + a) & 0xFF) ^ b, i3 + R3) + (R2 ^ 0x5D)) & 0xFF
            R3 = (R3 ^ ((R2 >> 1) ^ seed)) & 1
        else:
            return 0, hits, seed
    return 0, hits, seed
```

当然这个vm解析器是用来校验的，解题直接模仿着写z3求解即可

```
import idapro, struct
WORK = r"C:\Users\lenovo\Desktop\work\chall.exe"
idapro.open_database(WORK, run_auto_analysis=False)
import ida_bytes
from z3 import *

# ---------- 1488 字节表 → 62 个 24 字节项 → 4 个帧 dword ----------
raw = ida_bytes.get_bytes(0x140015420, 62 * 24)
M32 = 0xFFFFFFFF

def rotl32(v, n):
    n &= 31
    return ((v << n) | (v >> ((32 - n) & 31))) & M32

def frame_mix(eid, ck1, tag, i):          # sub_140001970
    v5 = ((270549121 * tag) ^ (ck1 << 11)) & M32
    v7 = ((2135587861 * i) ^ (73244475 * eid) ^ v5 ^ 0x9E3779B9) & M32
    return rotl32(v7, (eid + 3 * i + tag) & 31)

ents = []
for i in range(62):
    eid, typ, tag, ck1, _ck2 = struct.unpack_from("<HBBHH", raw, i * 24)
    r = struct.unpack_from("<4I", raw, i * 24 + 8)
    f = [r[k] ^ frame_mix(eid, ck1, tag, k) for k in range(4)]
    ents.append((eid, typ, tag, f))

# ---------- 装填：置换表 mp + 两段字节码（sub_140001B40） ----------
mp   = [None] * 26
used = [0] * 26
prog = {2: bytearray(), 3: bytearray()}
cur  = 0
for eid, typ, tag, f in ents:
    if eid != cur or tag != typ:          # 游标门 + 干扰项
        continue
    if typ == 1:                          # 0x00_CC_BB_01
        pos = (f[0] >> 16) & 0xFF
        if pos >= 26 or used[pos]:
            continue
        mp[eid] = pos
        used[pos] = 1
    else:                                 # 0xD2_tt_ii_0C → 追加 12 字节
        prog[typ] += struct.pack("<3I", f[1], f[2], f[3])
    cur += 1
progA, progB = bytes(prog[2]), bytes(prog[3])

OP = [0xA6, 0xB1, 0xC2, 0xD3, 0xE4, 0xF5, 0x86, 0x97, 0x78, 0x69]

def dec(b, state, key):
    v = b ^ key
    if v == 0x4B:
        return 9 if (state & 1) else 10
    if v == 0x5C:
        return 10
    return OP.index(v) if v in OP else -1


def solve_flag():
    ch = [BitVec("c%d" % i, 8) for i in range(26)]
    s = Solver()
    for c in ch:
        s.add(Or(And(c >= 0x30, c <= 0x39), And(c >= 0x41, c <= 0x5A),
                 And(c >= 0x61, c <= 0x7A)))
    seed = BitVecVal(0x42, 8)
    for prog, key in ((progA, 0x19), (progB, 0x36)):
        state = seed & 1
        R0 = R1 = R2 = BitVecVal(0, 8)
        ip = 0
        while ip < len(prog):
            op = dec(prog[ip], 0, key) 
            ip += 1
            if op == 0:
                R0 = ch[mp[prog[ip]]]; ip += 1
            elif op == 1:
                R1 = BitVecVal(prog[ip], 8); ip += 1
            elif op == 2:
                R0 = R0 ^ R1
            elif op == 3:
                R0 = R0 + R1
            elif op == 4:
                R0 = RotateLeft(R0, prog[ip] & 7); ip += 1
            elif op == 5:
                s.add(R0 == prog[ip]); ip += 1 
            elif op == 6:
                seed = RotateLeft(seed ^ R2, 1)
            elif op == 7:
                ip += 1 + prog[ip]
            elif op == 8:
                break
            elif op == 9:
                R0, R1 = R1, R0
            elif op == 10:
                i1, i2, i3 = prog[ip], prog[ip + 1], prog[ip + 2]; ip += 3
                a, b = ch[mp[i1]], ch[mp[i2]]
                R2 = (RotateLeft(R0, 1) ^ b) + (RotateLeft(a, 3) ^ R0)
                R2 = R2 ^ If(state == 0, BitVecVal(0, 8), RotateLeft(b, 2))
                sh = (BitVecVal(i3, 8) + (state & 1)) & 7
                t  = (R0 + a) ^ b
                R0 = ((t << sh) | LShR(t, (BitVecVal(8, 8) - sh) & 7)) + (R2 ^ 0x5D)
                state = (state ^ LShR(R2, 1) ^ seed) & 1
    return bytes(s.model()[c].as_long() for c in ch) if s.check() == sat else None

flag = solve_flag()
print("%s" % flag.decode())

```







### AI分析

ai分析算法和小程序是非常快的，找到数据和解析器（甚至不用，直接让ai输出flag都行），把需要注意的函数标出来，写个提示词直接跑出来了，不需要人工分析算法，非常节省时间



#### 一、结论

- 凭证：`ISCC{x52So5srqAZIPtrsaY9IrdEnUZ}`（26 个字符，在 `0-9A-Za-z` 范围内**唯一**）
- 一句话机制：`main` 拿到输入后，用一个 **62 条表项的描述符表**把凭证“搬运”成一块运行时上下文 `ctx`，再用**基于 VEH 的伪调用**把每帧送进一个**字节码虚拟机**，最后要求两段字节码（216 / 144 字节）里的 30 个比较点全部成立。

#### 二、完整分析链路（9 步）

| #    | 现象                                                    | 手段                                         | 结论                                                         |
| ---- | ------------------------------------------------------- | -------------------------------------------- | ------------------------------------------------------------ |
| 1    | 64 位 console 程序，64 字节栈帧 + GS cookie             | 反汇编 `0x140001010`                         | `ISCC{26 alnum}`，`:2A0` 去换行、`:1A60` 校验格式            |
| 2    | `140002050` 里只有 `RaiseException`，单步抓不到“主逻辑” | 读 `1400022A0` 反汇编                        | **VEH 假 call**：handler 改写 CONTEXT.Rip → 跳到 `140001F40`，再尾跳 `140001B40` |
| 3    | 干净跑永远失败，`140020A56` 恒 0                        | 交叉引用 `140002250` / 扫 `[reg+16h]` 写指令 | **一次性凭证**：单步异常才上膛（`2250` 写 1），`1400021C0` 用完立刻清零（`21DD/21E1`） |
| 4    | 断点 `1400015FC` 永不命中                               | 读 `ctx` 计数器                              | 56 帧必须逐帧上膛，否则 `cursor` 不前进，VM 永不被调用       |
| 5    | 62 项 × 24B 表，每项 4 个 dword                         | 反汇编 `140001AE0/1400013F0/140001970`       | 表项自校验 + `frame_mix` 异或出 4 个“帧” dword               |
| 6    | 每帧按 `type` 分派                                      | 反汇编 `140001B40`                           | `type1`(26 条)填置换表；`type2/3`(18+12 条)追加 12 字节字节码 |
| 7    | 最后 `140001480` 跑 216/144 字节                        | 反汇编 + 取 opcode 表                        | **10 条 opcode 的 VM**，含自指的 state 混淆                  |
| 8    | 静态切块到 pc≈66 就断                                   | 跟 `op7` 跳转 + 处理 `0x4B` 歧义             | 全静态反汇编成功：A 99 条指令 / B 67 条                      |
| 9    | 26 未知数、30 条 8bit 约束                              | z3 位向量建模                                | 唯一解，两段 VM 均返回 1                                     |

**突破口**：第 3、4 步确认“动态不能让逻辑自己跑起来”之后，把注意力从“跑程序”转成“重建 `ctx`”——它是**纯静态数据**，于是整题变成“解析表 + 复刻解释器 + 解方程”。

#### 三、核心数据结构

**描述符（`0x15420`，62 × 24B）**

| 偏移 | 字段      | 说明                                       |
| ---- | --------- | ------------------------------------------ |
| `+0` | `u16 id`  | 必须 `< 0x38`，且必须等于 `ctx[0x4E]` 游标 |
| `+2` | `u8 type` | 1 / 2 / 3                                  |
| `+3` | `u8 tag`  | 必须 `== type`                             |
| `+4` | `u16 ck1` | 参与 mix                                   |
| `+6` | `u16 ck2` | 校验用（6 个干扰项主要改这里）             |
| `+8` | `4 × u32` | 原始帧，异或后使用                         |

**`ctx`（栈上 `rsp+0x70`，0xE22 字节）**

| 偏移                 | 内容                                                   |
| -------------------- | ------------------------------------------------------ |
| `0x00–0x19`          | 输入的 26 个字符                                       |
| `0x1A–0x33`          | 置换表 `map[id] = 位置`                                |
| `0x34–0x4D`          | 26 个占位标志（裁决要求全 1）                          |
| `0x4E`               | 游标，必须涨到 `0x38`                                  |
| `0x50/52/54`         | 三类帧“收到”计数                                       |
| `0x56/58/5A`         | 三类帧“通过”计数                                       |
| `0x5C / 0x5E / 0x60` | 拒绝 / **VM 失败（必须 0）** / 查表命中                |
| `0x62`               | 程序 A（216 = 0xD8 字节）                              |
| `0x13A`              | 程序 B（144 = 0x90 字节）                              |
| `0x212 / 0x214`      | 两段长度，裁决要求 `0xD8` / `0x90`                     |
| `0x216`              | opcode 解码的 state 种子（`'B'`），**被 op6 就地改写** |
| `0x217/218/219`      | 三类 key = `0x60 / 0x19 / 0x36`                        |
| `0x21A–0x21C`        | 每类完成标志                                           |

VM A 读 `ctx[0x218]=0x19`，VM B 读 `ctx[0x219]=0x36`。

#### 四、核心算法与方程

**1) 帧解码（`1400013F0` + `140001970`）**

$$
f_i = \text{raw}_i \oplus \text{rotl32}\Big(\big(0x7F4A7C15\cdot i\big)\oplus\big(0x045D9F3B\cdot id\big)\oplus\big(0x10204081\cdot tag\big)\oplus(ck_1\ll 11)\oplus 0x9E3779B9,\ (id+3i+tag)\bmod 32\Big)
$$

**2) 帧格式（`140001B40` 的判定）**

```
type1 : f0 = 0x00_CC_BB_01   BB=id, CC=字符位置(<26)   f1 = 'TWTA'
        → map[id] = CC,  ctx[0x34+CC] = 1
type≥2: f0 = 0xD2_tt_ii_0C   tt=type, ii=id
        → 把 f1,f2,f3 三个 dword 的 12 字节追加到程序 A(type2) / B(type3)
```

**3) opcode 解码（`1400013A0`）**

```
v = byte ^ key
v == 0x4B → state 为奇返回 9，为偶返回 10        ← 自指歧义点
v == 0x5C → 10
否则在表 [a6 b1 c2 d3 e4 f5 86 97 78 69] 里找下标(0..9)，找不到 = 非法
```

**4) 虚拟机（`140001480`）10 条指令**

| op   | 语义                                                    |
| ---- | ------------------------------------------------------- |
| 0    | `acc = ctx[ctx[0x1A+imm]]`（**双间接**：置换表 → 字符） |
| 1    | `top = imm`                                             |
| 2    | `acc ^= top`                                            |
| 3    | `acc += top`（mod 256）                                 |
| 4    | `acc = rotl8(acc, imm)`                                 |
| 5    | **`acc == imm` 否则整段返回 0**                         |
| 6    | `seed = rotl8(v11 ^ seed, 1)`（要求上次比较成功）       |
| 7    | 条件跳转 `pc += imm`（要求上次比较成功）                |
| 8    | 停机；流剩余字节必须全 0 才算返回 1                     |
| 9    | `swap(acc, top)`                                        |
| 10   | 见下                                                    |

**5) op10 的混合方程（这题的心脏）**

$$
\begin{aligned}
a &= ch[map[i_1]],\quad b = ch[map[i_2]]\\
v &= \big(\text{rotl8}(acc,1)\oplus b\big)\ \boxplus\ \big(\text{rotl8}(a,3)\oplus acc\big)\\
v &\mathrel{\oplus}= \text{rotl8}(b,2)\quad\text{（仅当 state} \ne 0\text{）}\\
acc' &= \text{rotl8}\big(((acc\boxplus a)\oplus b),\ (i_3+state)\bmod 8\big)\ \boxplus\ (v\oplus 0x5D)\\
state' &= \big(state \oplus ((v\gg 1)\oplus seed)\big)\ \&\ 1
\end{aligned}
$$

其中 $\boxplus$ 为 mod 256 加，`rotl8(x,n) = ((x<<n)|(x>>(8-n))) & 0xFF`。

**6) 每块的结构 = 一条方程**

```
op0(imm0) ; op10(imm1,imm2,imm3) ; [op1(常数) + op2/op3] ; op5(exp) ; op6
```

即 $\ f(state;\ ch[p_0],ch[p_1],ch[p_2]) == exp\ $，程序 A 18 块、程序 B 12 块，共 30 条方程、26 个未知数（每个字符 62 种取值）。

**7) 最终裁决（`140001E40`）**

```
ctx[0x4E]==0x38  &&  ctx[0x5E]==0  &&  u16@0x212==0xD8  &&  u16@0x214==0x90
&&  ctx[0x34..0x4D] 全为 1
```

#### 五、z3 建模要点（四个必须踩对的点）

1. **变量旋转**：z3 的 `RotateLeft` 只吃常数，`i3+state` 是符号量，要展开成
   `sh=(i3+state)&7; (t<<sh) | LShR(t, (8-sh)&7)`。
2. **`If(state==0, 0, RotateLeft(b,2))`** 用来表达“仅当 state 非 0 才多混一项”。
3. **A→B 必须串联**：`ctx[0x216]` 是共享的，A 的 op6 改完 B 接着用。我第一版把两段独立跑，B 一定在第一个比较失败。
4. **别加多余的 guard**：我曾强行要求“`0x4B` 处 state 必须为 0”，结果 UNSAT；去掉后求解成功，而**具体模拟器跑一遍仍返回 1**——反过来证明实际路径上 state 确实是偶，假设自洽。

约束除了 30 条比较，再加字符集：`0-9 / A-Z / a-z`。求解后**再用具体模拟器复核**（`run_vm` 走完两段都返回 1、30 个比较全对），才算闭环；我另加了一条 blocking 约束证明解唯一。

#### 六、脚本结构（`twta_vm.py`，约 330 行）

| 函数                          | 作用                                                         |
| ----------------------------- | ------------------------------------------------------------ |
| `read_rva(path, rva, size)`   | 自解析 PE：DOS→NT→Section 头，RVA 映射文件偏移               |
| `frame_mix(idx, ck1, tag, i)` | 复刻 `140001970`（`rotl32` + 三个乘法常量）                  |
| `load_descriptors()`          | 取 62×24B，解出 4 个帧 dword                                 |
| `check_descriptor()`          | 用 `140001B40` 的判定条件**自证**解码正确（28/18/12/deny 分布） |
| `build_ctx()`                 | 按 id 顺序装填 → 置换表 + 程序 A/B（干扰项靠 `id==cursor` 自动跳过） |
| `decode_op()` / `run_vm()`    | 具体解释器（含 trace / lenient 两种调试模式）                |
| `parse_prog()`                | 线性反汇编：跟 `op7` 跳转、`0x4B` 按 op10 解并打上 `state==0` 标记 |
| `solve_z3()`                  | 把指令流翻译成 z3 约束，返回 26 字节                         |

骨架：

```python
ctx = build_ctx(load_descriptors())             # 纯静态重建
insA, _ = parse_prog(ctx[0x62:0x62+216],  ctx[0x218], tables)
insB, _ = parse_prog(ctx[0x13A:0x13A+144], ctx[0x219], tables)
flag = solve_z3(ctx, perm, [insA, insB])        # 30 条约束
chk = bytearray(ctx); chk[0:26] = flag
assert run_vm(chk, 0, tables)[0] == 1           # 具体复核 A
assert run_vm(chk, 1, tables)[0] == 1           # 接着复核 B（就地共享 ctx216）
```



```
import struct
import sys

LEXE = r"D:\wp\twta_recorder\twta_recorder2.exe"
IMAGE_BASE = 0x140000000
RVA_TABLE = 0x15420        # 62 * 24 的描述符表
RVA_OPCODES = 0x16058      # 两套 11 字节的 opcode 反查表

M32 = 0xFFFFFFFF


# --------------------------------------------------------------------------
# 最小 PE 读取: 把 RVA 映射成文件偏移
# --------------------------------------------------------------------------
def read_rva(path, rva, size):
    with open(path, "rb") as f:
        data = f.read()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew + 4] == b"PE\0\0"
    nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optsz = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    sec = e_lfanew + 24 + optsz
    for i in range(nsec):
        o = sec + i * 40
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, o + 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return data[roff + (rva - vaddr): roff + (rva - vaddr) + size]
    raise ValueError("RVA 0x%X 不在任何区段内" % rva)


# --------------------------------------------------------------------------
# 描述符与帧解码
# --------------------------------------------------------------------------
def rotl32(v, n):
    n &= 31
    return ((v << n) | (v >> ((32 - n) & 31))) & M32


def rotl8(x, n):
    n &= 7
    return ((x << n) | (x >> ((8 - n) & 7))) & 0xFF


def frame_mix(idx, ck1, tag, i):
    """sub_140001970"""
    v5 = ((270549121 * tag) ^ (ck1 << 11)) & M32
    n = (idx + i + tag + 2 * i) & 0x1F
    v7 = ((2135587861 * i) ^ (73244475 * idx) ^ v5 ^ 0x9E3779B9) & M32
    return rotl32(v7, n)


def load_descriptors(path=LEXE):
    """返回 [(index, id, type, tag, ck1, ck2, [4 个原始 dword], [4 个解码后的帧 dword])]"""
    raw = read_rva(path, RVA_TABLE, 62 * 24)
    out = []
    for i in range(62):
        eid, typ, tag, ck1, ck2 = struct.unpack_from("<HBBHH", raw, i * 24)
        w = struct.unpack_from("<4I", raw, i * 24 + 8)
        f = [w[k] ^ frame_mix(eid, ck1, tag, k) for k in range(4)]
        out.append((i, eid, typ, tag, ck1, ck2, w, f))
    return out


def check_descriptor(d):
    """用 sub_140001B40 里的判定条件自证解码正确"""
    i, eid, typ, tag, ck1, ck2, w, f = d
    if eid >= 0x38 or tag != typ:
        return "deny"                       # 6 个干扰项
    if typ == 1:
        ok = ((f[0] & 0xFF) == 1 and (f[0] >> 8) & 0xFF == eid
              and (f[0] >> 16) & 0xFF < 0x1A and f[1] == 0x54574154)  # 'TWTA'
        return "type1" if ok else "parse-fail"
    ok = ((f[0] >> 24) == 0xD2 and (f[0] >> 16) & 0xFF == typ
          and (f[0] >> 8) & 0xFF == eid and (f[0] & 0xFF) == 12)
    return "type%d" % typ if ok else "parse-fail"


def build_ctx(descs):
    """按 140001B40 的装填规则重建 clr(=ctx 内容), 返回 ctx 字节串"""
    ctx = bytearray(0xE22)
    ctx[0x216] = 0x42                                   # main: ctx+0x216 = 'B'
    key_of_type = {1: 0x60, 2: 0x19, 3: 0x36}           # 1400021C0 算出来的 key
    cursor = 0
    for d in descs:
        kind = check_descriptor(d)
        if kind not in ("type1", "type2", "type3"):
            continue                                     # 干扰项/校验失败
        i, eid, typ, tag, ck1, ck2, w, f = d
        if eid != cursor:
            continue                                     # 必须按 id 顺序
        if typ == 1:
            pos = (f[0] >> 16) & 0xFF
            ctx[0x1A + eid] = pos
            ctx[0x34 + pos] = 1
        else:
            base = 0x62 + 0xD8 * (typ - 2)
            ln = struct.unpack_from("<H", ctx, 0x212 + 2 * (typ - 2))[0]
            ctx[base + ln: base + ln + 12] = struct.pack("<3I", f[1], f[2], f[3])
            struct.pack_into("<H", ctx, 0x212 + 2 * (typ - 2), ln + 12)
        ctx[0x216 + typ] = key_of_type[typ]
        ctx[0x21A + typ - 1] = 1
        cursor += 1
    struct.pack_into("<H", ctx, 0x4E, cursor)
    return bytes(ctx)


# --------------------------------------------------------------------------
# 解释器 (sub_140001480)
# --------------------------------------------------------------------------
def decode_op(byte, state, key, tables):
    v = byte ^ key
    if v == 0x4B:
        return 9 if (state & 1) else 10
    if v == 0x5C:
        return 10
    t = tables[1] if (state & 1) else tables[0]
    try:
        return t.index(v)
    except ValueError:
        return -1


def run_vm(ctxin, sel, tables, trace=None, lenient=False):
    """返回 (是否通过, [(pc, acc, 期望值)])

    lenient=True 时忽略比较失败, 用于把整段程序跑完看结构
    """
    ctx = ctxin if isinstance(ctxin, bytearray) else bytearray(ctxin)
    key = ctx[0x218 + sel]
    state = ctx[0x216] & 1
    ln = struct.unpack_from("<H", ctx, 0x212 + 2 * sel)[0]
    base = 0x62 + 0xD8 * sel
    prog = ctx[base: base + ln]
    pc = acc = top = v11 = last_ok = 0
    hits = []
    for _ in range(0x100):
        if pc >= ln:
            return 0, hits
        op = decode_op(prog[pc], state, key, tables)
        pc0 = pc
        pc += 1
        if op < 0:
            return 0, hits
        if op == 0:
            if pc >= ln or prog[pc] >= 0x1A:
                return 0, hits
            acc = ctx[ctx[0x1A + prog[pc]]]      # 双间接: 置换表 -> 字符
            pc += 1
        elif op == 1:
            if pc >= ln:
                return 0, hits
            top = prog[pc]
            pc += 1
        elif op == 2:
            acc ^= top
        elif op == 3:
            acc = (acc + top) & 0xFF
        elif op == 4:
            if pc >= ln:
                return 0, hits
            acc = rotl8(acc, prog[pc])
            pc += 1
        elif op == 5:
            if pc >= ln:
                return 0, hits
            exp = prog[pc]
            pc += 1
            ok = acc == exp
            hits.append((pc0, acc, exp))
            last_ok = 1 if ok else 0
            if not ok and not lenient:
                return 0, hits
        elif op == 6:
            if not last_ok and not lenient:
                return 0, hits
            ctx[0x216] = rotl8(v11 ^ ctx[0x216], 1)
            if lenient:
                last_ok = 1
        elif op == 7:
            if pc >= ln:
                return 0, hits
            n = prog[pc]
            pc += 1
            if n == 0 or not last_ok or n > ln - pc:
                return 0, hits
            pc += n
        elif op == 8:
            return (1 if all(b == 0 for b in prog[pc:]) else 0), hits
        elif op == 9:
            acc, top = top, acc
        elif op == 10:
            if pc + 3 > ln:
                return 0, hits
            i1, i2, i3 = prog[pc], prog[pc + 1], prog[pc + 2]
            if i1 >= 0x1A or i2 >= 0x1A:
                return 0, hits
            pc += 3
            a = ctx[0x1A + i1]
            a = ctx[a]
            b = ctx[ctx[0x1A + i2]]
            v11 = ((rotl8(acc, 1) ^ b) + (rotl8(a, 3) ^ acc)) & 0xFF
            if state:
                v11 ^= rotl8(b, 2)
            acc = (rotl8(((acc + a) & 0xFF) ^ b, i3 + state) + (v11 ^ 0x5D)) & 0xFF
            state = (state ^ ((v11 >> 1) ^ ctx[0x216])) & 1
        else:
            return 0, hits
        if trace is not None:
            trace.append((sel, pc0, op))
    return 0, hits


# --------------------------------------------------------------------------
def parse_prog(prog, key, tables):
    """线性反汇编两段程序, 返回 ([(pc, op, args, state_guard)], 尾部是否全零)

    假设: 所有 op5 都成立 -> op7 必跳; 0x4B 一律按 op10 解(state 必须为偶).
    """
    ln = len(prog)
    pc, out, tail_zero = 0, [], True
    while pc < ln:
        p = pc
        v = prog[pc] ^ key
        pc += 1
        guard = False
        if v == 0x5C:
            op = 10
        elif v == 0x4B:
            op, guard = 10, True
        else:
            if v not in tables[0]:
                raise ValueError("pc=%d 字节 %02X 解码失败" % (p, prog[p]))
            op = tables[0].index(v)
        if op in (0, 1, 4, 5):
            args = (prog[pc],)
            pc += 1
        elif op == 10:
            args = (prog[pc], prog[pc + 1], prog[pc + 2])
            pc += 3
        elif op == 7:
            n = prog[pc]
            pc += 1
            args = (n,)
            pc += n
        else:
            args = ()
        out.append((p, op, args, guard))
        if op == 8:
            tail_zero = all(x == 0 for x in prog[pc:])
            break
    return out, tail_zero


def solve_z3(ctx, perm, progs, use_guard=True, only=None, avoid=None):
    """把两段程序翻译成 z3 约束, 解 26 个字符"""
    from z3 import (BitVec, BitVecVal, Solver, RotateLeft, LShR, If,
                    Or, And, sat)
    chars = [BitVec("c%d" % i, 8) for i in range(26)]
    s = Solver()
    for c in chars:                                    # 字符集 0-9A-Za-z
        s.add(Or(And(c >= 0x30, c <= 0x39),
                 And(c >= 0x41, c <= 0x5A),
                 And(c >= 0x61, c <= 0x7A)))
    ctx216 = BitVecVal(0x42, 8)                        # main 写死的 'B'
    for ins in (progs if only is None else [progs[only]]):  # 两段程序首尾相接执行
        state = ctx216 & 1
        acc = BitVecVal(0, 8)
        top = BitVecVal(0, 8)
        v11 = BitVecVal(0, 8)
        for pc, op, args, guard in ins:
            if guard and use_guard:
                s.add(state == 0)                      # 该位置必须按 op10 解
            if op == 0:
                acc = chars[perm[args[0]]]
            elif op == 1:
                top = BitVecVal(args[0], 8)
            elif op == 2:
                acc = acc ^ top
            elif op == 3:
                acc = acc + top
            elif op == 4:
                acc = RotateLeft(acc, args[0] & 7)
            elif op == 5:
                s.add(acc == args[0])
            elif op == 6:
                ctx216 = RotateLeft(ctx216 ^ v11, 1)
            elif op == 8:
                break
            elif op == 9:
                acc, top = top, acc
            elif op == 10:
                i1, i2, i3 = args
                a, b = chars[perm[i1]], chars[perm[i2]]
                v11 = (RotateLeft(acc, 1) ^ b) + (RotateLeft(a, 3) ^ acc)
                # state 为 1 时额外混一项 rotl8(b,2)
                v11 = v11 ^ If(state == 0, BitVecVal(0, 8), RotateLeft(b, 2))
                # 旋转量 = i3 + state, 用变量移位展开 rotl8
                sh = (BitVecVal(i3, 8) + (state & 1)) & 7
                t = ((acc + a) ^ b)
                r = (t << sh) | LShR(t, (BitVecVal(8, 8) - sh) & 7)
                acc = r + (v11 ^ 0x5D)
                state = (state ^ LShR(v11, 1) ^ ctx216) & 1
    if avoid is not None:                              # 找"另一个解"用
        s.add(Or(*[chars[i] != avoid[i] for i in range(26)]))
    if s.check() != sat:
        return None
    m = s.model()
    return bytes(m[c].as_long() for c in chars)


def main():
    path = LEXE
    descs = load_descriptors(path)
    kinds = [check_descriptor(d) for d in descs]
    print("描述符解析: type1=%d type2=%d type3=%d deny=%d 其它=%d" % (
        kinds.count("type1"), kinds.count("type2"), kinds.count("type3"),
        kinds.count("deny"), sum(1 for k in kinds if k not in
                                 ("type1", "type2", "type3", "deny"))))
    ctx = build_ctx(descs)
    print("置换表 map[0..25] =", list(ctx[0x1A:0x34]))
    print("程序 A 长度=%d 程序 B 长度=%d" % (
        struct.unpack_from("<H", ctx, 0x212)[0],
        struct.unpack_from("<H", ctx, 0x214)[0]))
    print("程序 A:", ctx[0x62:0x72].hex(" "))
    print("程序 B:", ctx[0x13A:0x14A].hex(" "))

    raw = read_rva(path, RVA_OPCODES, 22)
    tables = (list(raw[:11]), list(raw[11:]))
    print("opcode 表:", raw.hex(" "))

    # 用调试器里那次的输入(26 个 'a')复核第一个比较点
    test = bytearray(ctx)
    test[0:26] = b"a" * 26
    for sel in (0, 1):
        ok, hits = run_vm(test, sel, tables)
        print("VM %s: 返回 %d, 命中比较 %s" % (
            "AB"[sel], ok, ["pc=%d acc=%02X exp=%02X" % h for h in hits[:3]]))

    # ------------------------------------------------------------------
    # 4. 线性反汇编: 所有比较都成立(所以 op7 必跳), 0x4B 一律当 op10
    #    (合法输入下这些位置 state 必须是偶数 —— 这个会作为约束交给 z3)
    # ------------------------------------------------------------------
    perm = list(ctx[0x1A:0x34])
    progs = []
    for sel in (0, 1):
        ln = struct.unpack_from("<H", ctx, 0x212 + 2 * sel)[0]
        prog = ctx[0x62 + 0xD8 * sel: 0x62 + 0xD8 * sel + ln]
        ins, tail_zero = parse_prog(prog, ctx[0x218 + sel], tables)
        print("\n=== 程序 %s: %d 条指令, 尾部全零=%s ===" % ("AB"[sel], len(ins), tail_zero))
        for pc, op, args, guard in ins:
            print("  %s pc=%3d op=%2d %s%s" % ("AB"[sel], pc, op,
                  "".join("%02X " % a for a in args), " <state=0>" if guard else ""))
        progs.append(ins)

    # ------------------------------------------------------------------
    # 5. z3 求解
    # ------------------------------------------------------------------
    flag = solve_z3(ctx, perm, progs)
    if flag is None:
        print("\nz3: UNSAT —— 解析假设需要调整")
        return
    {% raw %}print("\nz3 解: ISCC{%s}" % flag.decode()){% endraw %}
    chk = bytearray(ctx)
    chk[0:26] = flag
    rets = []
    for sel in (0, 1):
        okk, hits = run_vm(chk, sel, tables)          # A 会就地改写 ctx+0x216, B 接着用
        rets.append(okk)
        print("  复核 VM %s: 返回 %d, %d 个比较点%s" % (
            "AB"[sel], okk, len(hits),
            ", acc 全对" if all(h[1] == h[2] for h in hits) else ", 有 acc 不符"))
    print("  => %s" % ("两段 VM 全部返回 1, ctx+0x5E 保持 0"
                       if all(rets) else "仍有比较未通过"))
    if solve_z3(ctx, perm, progs, use_guard=False, avoid=flag) is None:
        print("  => 在 0-9A-Za-z 范围内该解唯一")


if __name__ == "__main__":
    main()

```

