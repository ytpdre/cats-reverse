#!/usr/bin/env python3
"""阶段 5：把 detect.json + ghidra.json 合成静态报告站 site/。"""
import json
import os
import shutil
import sys

REPORT = sys.argv[1] if len(sys.argv) > 1 else "report"
SITE = sys.argv[2] if len(sys.argv) > 2 else "site"


def load(name, default):
    p = os.path.join(REPORT, name)
    if not os.path.exists(p):
        return default
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def fmt_bytes(n):
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return "%.1f %s" % (n, unit) if unit != "B" else "%d B" % n
        n /= 1024.0
    return str(n)


INDEX_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>宠爱天使 · 原版逆向报告</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<header>
  <h1>宠爱天使 · 原版 Win32 逆向报告</h1>
  <p class="sub">GitHub Actions + Ghidra Headless · 零 Token 漏斗流水线 · 由 <a href="https://github.com/ytpdre/cats-reverse">ytpdre/cats-reverse</a> 自动生成</p>
  <p class="sub" id="stamp">__STAMP__</p>
</header>

<nav class="tabs">
  <button class="tab on" data-v="overview">总览</button>
  <button class="tab" data-v="funcs">函数浏览器</button>
  <button class="tab" data-v="imports">导入表 / API</button>
  <button class="tab" data-v="strings">字符串</button>
  <button class="tab" data-v="pipeline">流水线</button>
</nav>

<main>
<section id="overview" class="view on">
  <div id="targets"></div>
</section>

<section id="funcs" class="view">
  <div class="bar">
    <input id="q" placeholder="搜函数名 / API / 字符串 / 伪码片段">
    <label><input type="checkbox" id="hideLib" checked> 隐藏库函数</label>
    <span id="cnt" class="cnt"></span>
  </div>
  <div id="flist" class="flist"></div>
  <pre id="fcode" class="code">选中左侧函数查看伪 C 代码</pre>
</section>

<section id="imports" class="view">
  <div id="importsBody"></div>
</section>

<section id="strings" class="view">
  <div class="bar"><input id="sq" placeholder="搜字符串"></div>
  <div id="slist" class="slist"></div>
</section>

<section id="pipeline" class="view">
  <h2>五阶段漏斗</h2>
  <table class="tbl">
    <tr><th>阶段</th><th>动作</th><th>Token</th><th>本仓库实现</th></tr>
    <tr><td>1 侦察</td><td>DIE 指纹、PE 头/资源/版本信息/导入表、字符串、API 锚点</td><td>0</td><td><code>scripts/detect.py</code></td></tr>
    <tr><td>2 反编译</td><td>Ghidra Headless 全函数伪 C + 调用图 + 交叉引用</td><td>0</td><td><code>ghidra_scripts/ExportFunctions.java</code></td></tr>
    <tr><td>3 降噪</td><td>库函数标记剔除、字符串与 API 锚点挂到函数</td><td>0</td><td>同上，<code>lib</code> 字段</td></tr>
    <tr><td>4 语义</td><td>自底向上逐层摘要，仅送裁剪后的热点函数切片</td><td>极低</td><td>按需，输入来自 <code>data/functions.json</code></td></tr>
    <tr><td>5 发布</td><td>静态报告站 → Pages，AtomGit 镜像</td><td>0</td><td><code>scripts/build_site.py</code></td></tr>
  </table>
  <h2>怎么放目标二进制</h2>
  <ol class="steps">
    <li>在 Releases 新建 tag（如 <code>target-1</code>），上传原版 exe 或 zip。</li>
    <li>Actions → reverse → Run workflow，<code>target_tag</code> 填该 tag。</li>
    <li>跑完本页刷新即是最新报告；报告 zip 会附回该 tag。</li>
  </ol>
  <p class="note">原软件依赖腾讯 QQ 宠物社区（2018 年停运），联网与活动逻辑无法真实复现；本站只呈现静态分析事实，用于 Web 版功能对齐。</p>
</section>
</main>

<footer>
  报告数据：<a href="data/detect.json">detect.json</a> · <a href="data/functions.json">functions.json</a> · <a href="data/strings.json">strings.json</a>
</footer>

<script src="app.js"></script>
</body>
</html>
"""

STYLE = """:root{--bg:#0f1115;--pnl:#171a21;--line:#262b36;--fg:#dfe3ea;--dim:#8a92a3;--acc:#5aa9ff;--warn:#ffb454;--ok:#54d18c}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue","PingFang SC","Microsoft YaHei",sans-serif}
header{padding:22px 18px 10px}
h1{font-size:19px;margin:0 0 6px}
h2{font-size:15px;margin:18px 0 8px;color:var(--acc)}
.sub{margin:2px 0;color:var(--dim);font-size:12.5px}
a{color:var(--acc);text-decoration:none}
a:hover{text-decoration:underline}
.tabs{display:flex;gap:6px;padding:6px 14px 0;border-bottom:1px solid var(--line);overflow:auto}
.tab{background:none;border:0;border-bottom:2px solid transparent;color:var(--dim);padding:8px 12px;font-size:13.5px;cursor:pointer;white-space:nowrap}
.tab.on{color:var(--fg);border-bottom-color:var(--acc)}
main{padding:14px}
.view{display:none}
.view.on{display:block}
.card{background:var(--pnl);border:1px solid var(--line);border-radius:10px;padding:14px;margin-bottom:14px}
.kv{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:6px 14px;font-size:13px}
.kv div{color:var(--dim)}
.kv b{color:var(--fg);font-weight:600}
.tag{display:inline-block;background:#202633;border:1px solid var(--line);border-radius:6px;padding:1px 7px;margin:2px 4px 2px 0;font-size:12px;color:var(--dim)}
.tag.hot{color:var(--warn);border-color:#4a3a20}
.tbl{width:100%;border-collapse:collapse;font-size:13px}
.tbl th,.tbl td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
.tbl th{color:var(--dim);font-weight:500}
.bar{display:flex;gap:10px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
input[type=text],#q,#sq{background:var(--pnl);border:1px solid var(--line);color:var(--fg);border-radius:8px;padding:8px 10px;min-width:260px}
.cnt{color:var(--dim);font-size:12.5px}
.flist{max-height:52vh;overflow:auto;border:1px solid var(--line);border-radius:8px;background:var(--pnl)}
.fitem{padding:7px 10px;border-bottom:1px solid var(--line);cursor:pointer;font-size:12.8px;display:flex;gap:8px;align-items:baseline}
.fitem:hover{background:#1e232d}
.fitem.sel{background:#232a36}
.fname{color:var(--fg);font-weight:600}
.faddr{color:var(--dim);font-size:11.5px}
.fmeta{margin-left:auto;color:var(--dim);font-size:11.5px;white-space:nowrap}
.code{background:#0b0d11;border:1px solid var(--line);border-radius:8px;padding:12px;max-height:46vh;overflow:auto;font:12px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;word-break:break-word}
.slist{max-height:60vh;overflow:auto;font:12px/1.6 ui-monospace,Menlo,monospace;background:var(--pnl);border:1px solid var(--line);border-radius:8px;padding:10px}
.slist div{padding:1px 0;color:#c6cdd9}
.steps{color:var(--dim);font-size:13px}
.steps code,code{background:#202633;border-radius:4px;padding:1px 5px;font-size:12px;color:#cfe3ff}
.note{color:var(--dim);font-size:12.5px;border-left:2px solid var(--warn);padding-left:10px}
.empty{color:var(--dim);padding:16px}
"""

APP = """(function(){
  var D = window.__DATA__ || {};
  var F = [];
  fetch('data/functions.json').then(function(r){return r.json()}).then(function(j){
    F = (j.functions||[]);
    document.getElementById('cnt').textContent = '函数 ' + (j.function_total||0) + ' 个，已导出伪码 ' + F.length + ' 个（库函数 ' + (j.library_like||0) + ' 已降噪）';
    renderFuncs();
  }).catch(function(e){
    document.getElementById('cnt').textContent = '未找到 functions.json（本次可能只跑了侦察阶段）';
  });

  document.querySelectorAll('.tab').forEach(function(b){
    b.onclick = function(){
      document.querySelectorAll('.tab').forEach(function(x){x.classList.remove('on')});
      document.querySelectorAll('.view').forEach(function(x){x.classList.remove('on')});
      b.classList.add('on');
      document.getElementById(b.dataset.v).classList.add('on');
    };
  });

  function esc(s){return String(s==null?'':s).replace(/[&<>"]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]})}

  var tpl = D.targets || [];
  var th = '';
  if(!tpl.length){
    th = '<div class="card"><b>还没有导入目标二进制</b><p class="sub">把原版 exe 传进 Releases 的 tag，然后在 Actions 手动运行 reverse，<code>target_tag</code> 填该 tag。</p></div>';
  }
  tpl.forEach(function(t){
    var pe = t.pe || {};
    th += '<div class="card"><h2>'+esc(t.file)+'</h2>';
    th += '<div class="kv">';
    var rows = [
      ['大小', fmt(t.size)], ['SHA256', (t.sha256||'').slice(0,24)+'…'],
      ['架构', pe.machine||'-'], ['格式', pe.magic||'-'], ['子系统', pe.subsystem||'-'],
      ['入口', pe.entrypoint||'-'], ['ImageBase', pe.image_base||'-'],
      ['导入函数', pe.import_total==null?'-':pe.import_total],
      ['DLL 数', pe.imports?Object.keys(pe.imports).length:'-'],
      ['字符串', t.strings_count], ['加壳可疑', pe.packed_suspect?'是':'否']
    ];
    rows.forEach(function(r){ th += '<div>'+r[0]+'：<b>'+esc(r[1])+'</b></div>'; });
    th += '</div>';
    if(pe.compiler_hints && pe.compiler_hints.length){
      th += '<h2>编译器 / 语言线索</h2><div>'+ pe.compiler_hints.map(function(h){return '<span class="tag hot">'+esc(h)+'</span>'}).join('') +'</div>';
    }
    if(pe.version_info && Object.keys(pe.version_info).length){
      th += '<h2>版本信息</h2><div class="kv">';
      Object.keys(pe.version_info).forEach(function(k){ th += '<div>'+esc(k)+'：<b>'+esc(pe.version_info[k])+'</b></div>'; });
      th += '</div>';
    }
    if(pe.api_anchors){
      th += '<h2>敏感 API 锚点分布</h2><table class="tbl"><tr><th>类别</th><th>命中</th></tr>';
      Object.keys(pe.api_anchors).forEach(function(c){
        th += '<tr><td>'+esc(c)+'</td><td>'+ pe.api_anchors[c].map(function(a){return '<span class="tag">'+esc(a)+'</span>'}).join('') +'</td></tr>';
      });
      th += '</table>';
    }
    if(pe.sections){
      th += '<h2>节区</h2><table class="tbl"><tr><th>名称</th><th>虚拟大小</th><th>原始大小</th><th>熵</th></tr>';
      pe.sections.forEach(function(s){ th += '<tr><td>'+esc(s.name)+'</td><td>'+s.vsize+'</td><td>'+s.raw+'</td><td>'+s.entropy+'</td></tr>'; });
      th += '</table>';
    }
    th += '</div>';
  });
  document.getElementById('targets').innerHTML = th;

  var im = '<div class="empty">无导入表数据</div>';
  if(tpl.length && tpl[0].pe && tpl[0].pe.imports){
    im = '<table class="tbl"><tr><th>DLL</th><th>函数数</th><th>函数</th></tr>';
    var e = tpl[0].pe.imports;
    Object.keys(e).sort(function(a,b){return e[b].count-e[a].count}).forEach(function(d){
      im += '<tr><td>'+esc(d)+'</td><td>'+e[d].count+'</td><td>'+ e[d].funcs.map(function(f){return '<span class="tag">'+esc(f)+'</span>'}).join('') +'</td></tr>';
    });
    im += '</table>';
  }
  document.getElementById('importsBody').innerHTML = im;

  fetch('data/strings.json').then(function(r){return r.json()}).then(function(list){
    var box = document.getElementById('slist');
    var render = function(kw){
      var out = [], n = 0;
      for(var i=0;i<list.length && n<3000;i++){
        if(!kw || list[i].toLowerCase().indexOf(kw)>=0){ out.push('<div>'+esc(list[i])+'</div>'); n++; }
      }
      box.innerHTML = out.join('') || '<div class="empty">无匹配</div>';
    };
    render('');
    document.getElementById('sq').oninput = function(){ render(this.value.trim().toLowerCase()); };
  }).catch(function(){});

  function fmt(n){
    if(n==null) return '-';
    if(n<1024) return n+' B';
    if(n<1048576) return (n/1024).toFixed(1)+' KB';
    return (n/1048576).toFixed(2)+' MB';
  }
  function esc2(s){return esc(s)}

  var sel = null;
  function renderFuncs(){
    var kw = document.getElementById('q').value.trim().toLowerCase();
    var hideLib = document.getElementById('hideLib').checked;
    var out = [], n = 0;
    for(var i=0;i<F.length && n<600;i++){
      var f = F[i];
      if(hideLib && f.lib) continue;
      var hay = (f.name+' '+(f.apis||[]).join(' ')+' '+(f.strings||[]).join(' ')).toLowerCase();
      if(kw && hay.indexOf(kw)<0 && (f.code||'').toLowerCase().indexOf(kw)<0) continue;
      out.push('<div class="fitem'+(sel===i?' sel':'')+'" data-i="'+i+'"><span class="fname">'+esc(f.name)+'</span><span class="faddr">'+esc(f.addr)+'</span><span class="fmeta">调用者 '+f.callers+' · 指令 '+f.instr+(f.apis&&f.apis.length?' · API '+(f.apis||[]).length:'')+'</span></div>');
      n++;
    }
    document.getElementById('flist').innerHTML = out.join('') || '<div class="empty">无匹配函数</div>';
    Array.prototype.forEach.call(document.querySelectorAll('.fitem'), function(el){
      el.onclick = function(){
        sel = +el.dataset.i;
        var f = F[sel];
        var head = '// ' + f.name + '  @' + f.addr + '  callers=' + f.callers + ' instr=' + f.instr + '\\n';
        if(f.apis && f.apis.length) head += '// APIs: ' + f.apis.join(', ') + '\\n';
        if(f.strings && f.strings.length) head += '// Strings: ' + f.strings.join(' | ') + '\\n';
        if(f.callees && f.callees.length) head += '// Calls: ' + f.callees.join(', ') + '\\n';
        document.getElementById('fcode').textContent = head + '\\n' + (f.code || '（库函数已降噪，未导出伪码）');
        renderFuncs();
      };
    });
  }
  var q = document.getElementById('q');
  if(q) q.oninput = renderFuncs;
  var hl = document.getElementById('hideLib');
  if(hl) hl.onchange = renderFuncs;
})();
"""


def main():
    detect = load("detect.json", {"targets": [], "skipped": [], "target_count": 0})
    ghidra = load("ghidra.json", {"functions": [], "function_total": 0, "library_like": 0})

    if os.path.isdir(SITE):
        shutil.rmtree(SITE)
    os.makedirs(os.path.join(SITE, "data"), exist_ok=True)

    # 伪码体量控制：总字符超过 6MB 时按函数截断
    funcs = ghidra.get("functions", [])
    budget = 6 * 1024 * 1024
    used = 0
    trimmed = []
    for f in funcs:
        code = f.get("code") or ""
        if used + len(code) > budget:
            f["code"] = code[:2000] + "\n/* ... 报告体积超限截断 ... */"
        used += len(f.get("code") or "")
        trimmed.append(f)
    ghidra["functions"] = trimmed

    strings = []
    for t in detect.get("targets", []):
        for s in t.get("strings_sample", []):
            strings.append(s.get("s", ""))
        for s in t.get("strings_keywords", []):
            strings.append(s)
    strings = sorted(set(strings))

    with open(os.path.join(SITE, "data", "detect.json"), "w", encoding="utf-8") as f:
        json.dump(detect, f, ensure_ascii=False)
    with open(os.path.join(SITE, "data", "functions.json"), "w", encoding="utf-8") as f:
        json.dump(ghidra, f, ensure_ascii=False)
    with open(os.path.join(SITE, "data", "strings.json"), "w", encoding="utf-8") as f:
        json.dump(strings, f, ensure_ascii=False)

    stamp = os.environ.get("BUILD_STAMP", "")
    html = INDEX_HTML.replace("__STAMP__", stamp)
    with open(os.path.join(SITE, "index.html"), "w", encoding="utf-8") as f:
        f.write(html)
    with open(os.path.join(SITE, "style.css"), "w", encoding="utf-8") as f:
        f.write(STYLE)

    payload = {
        "targets": detect.get("targets", []),
        "ghidra": {"function_total": ghidra.get("function_total", 0),
                   "library_like": ghidra.get("library_like", 0)},
    }
    app = "window.__DATA__ = " + json.dumps(payload, ensure_ascii=False) + ";\n" + APP
    with open(os.path.join(SITE, "app.js"), "w", encoding="utf-8") as f:
        f.write(app)
    with open(os.path.join(SITE, ".nojekyll"), "w", encoding="utf-8") as f:
        f.write("")

    total = sum(os.path.getsize(os.path.join(dp, fn))
                for dp, _d, fns in os.walk(SITE) for fn in fns)
    print("site 就绪：%d 个目标，%d 个函数，%.1f KB" % (
        len(detect.get("targets", [])), len(funcs), total / 1024.0))


if __name__ == "__main__":
    main()