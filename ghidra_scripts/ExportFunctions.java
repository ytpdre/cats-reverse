// 阶段 2+3：Ghidra Headless 全函数导出 + 库函数降噪 + 字符串/API 锚点挂载
// 用法: analyzeHeadless <proj> <name> -import <bin> -postScript ExportFunctions.java <outDir> <maxFuncs>
//@category cats-reverse

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class ExportFunctions extends GhidraScript {

    private static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) {
                        b.append(String.format("\\u%04x", (int) c));
                    } else {
                        b.append(c);
                    }
            }
        }
        return b.toString();
    }

    private static String q(String s) {
        return "\"" + esc(s) + "\"";
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDir = args.length > 0 ? args[0] : "ghidra-out";
        int maxFuncs = args.length > 1 ? Integer.parseInt(args[1]) : 800;
        int maxCode = args.length > 2 ? Integer.parseInt(args[2]) : 6000;

        java.io.File dir = new java.io.File(outDir);
        dir.mkdirs();
        String base = currentProgram.getName().replaceAll("[^A-Za-z0-9._-]", "_");

        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        Listing listing = currentProgram.getListing();
        ReferenceIterator refIter = currentProgram.getReferenceManager().getReferenceIterator(
                currentProgram.getMinAddress());

        FunctionIterator fit = currentProgram.getFunctionManager().getFunctions(true);
        List<Function> funcs = new ArrayList<Function>();
        while (fit.hasNext()) {
            funcs.add(fit.next());
        }
        println("函数总数: " + funcs.size());

        // 记录每个函数体内引用的字符串与外部 API
        java.util.Map<Long, Set<String>> strRefs = new java.util.HashMap<Long, Set<String>>();
        java.util.Map<Long, Set<String>> apiRefs = new java.util.HashMap<Long, Set<String>>();
        java.util.Map<Long, Integer> instrCount = new java.util.HashMap<Long, Integer>();

        while (refIter.hasNext() && !monitor.isCancelled()) {
            Reference ref = refIter.next();
            Address from = ref.getFromAddress();
            Address to = ref.getToAddress();
            if (from == null || to == null) {
                continue;
            }
            Function f = currentProgram.getFunctionManager().getFunctionContaining(from);
            if (f == null) {
                continue;
            }
            long key = f.getEntryPoint().getOffset();
            Symbol sym = getSymbolAt(to);
            if (sym == null) {
                continue;
            }
            if (sym.isExternal() || sym.getAddress().isExternalAddress()) {
                Set<String> s = apiRefs.get(key);
                if (s == null) {
                    s = new LinkedHashSet<String>();
                    apiRefs.put(key, s);
                }
                if (s.size() < 80) {
                    s.add(sym.getName());
                }
            } else if (sym.getSymbolType() != null && "Label".equals(sym.getSymbolType().getName())) {
                Data d = listing.getDataAt(to);
                if (d != null && d.getValue() != null) {
                    String v = d.getValue().toString();
                    if (v.length() >= 4 && v.length() < 400) {
                        Set<String> s = strRefs.get(key);
                        if (s == null) {
                            s = new LinkedHashSet<String>();
                            strRefs.put(key, s);
                        }
                        if (s.size() < 40) {
                            s.add(v);
                        }
                    }
                }
            }
        }

        // 排序：被调用次数优先，其次函数体指令数，决定哪些函数导出伪码
        final java.util.Map<Long, Integer> callers = new java.util.HashMap<Long, Integer>();
        for (Function f : funcs) {
            int n = 0;
            try {
                n = f.getCallingFunctions(monitor).size();
            } catch (Exception ignore) {
                n = 0;
            }
            callers.put(f.getEntryPoint().getOffset(), n);
            int ic = 0;
            try {
                Instruction ins = listing.getInstructionAt(f.getEntryPoint());
                Address a = ins == null ? null : ins.getAddress();
                while (a != null && f.getBody().contains(a) && ic < 20000) {
                    ic++;
                    ins = ins.getNext();
                    a = ins == null ? null : ins.getAddress();
                }
            } catch (Exception ignore) {
                ic = 0;
            }
            instrCount.put(f.getEntryPoint().getOffset(), ic);
        }

        Collections.sort(funcs, new Comparator<Function>() {
            public int compare(Function a, Function b) {
                Integer ca = callers.get(a.getEntryPoint().getOffset());
                Integer cb = callers.get(b.getEntryPoint().getOffset());
                int r = (cb == null ? 0 : cb) - (ca == null ? 0 : ca);
                if (r != 0) {
                    return r;
                }
                Integer ia = instrCount.get(a.getEntryPoint().getOffset());
                Integer ib = instrCount.get(b.getEntryPoint().getOffset());
                return (ib == null ? 0 : ib) - (ia == null ? 0 : ia);
            }
        });

        PrintWriter w = new PrintWriter(new java.io.OutputStreamWriter(
                new java.io.FileOutputStream(new java.io.File(dir, "ghidra.json")), "UTF-8"));

        int totalInstr = 0;
        for (Integer v : instrCount.values()) {
            totalInstr += v;
        }
        w.println("{\"program\":" + q(base)
                + ",\"language\":" + q(currentProgram.getLanguageID().toString())
                + ",\"compiler\":" + q(String.valueOf(currentProgram.getCompilerSpec().getCompilerSpecID()))
                + ",\"image_base\":" + q(currentProgram.getImageBase().toString())
                + ",\"function_total\":" + funcs.size()
                + ",\"instruction_total\":" + totalInstr
                + ",\"library_like\":" + countLibraryLike(funcs)
                + ",\"decompiled_cap\":" + maxFuncs
                + ",\"functions\":[");

        int done = 0;
        boolean first = true;
        for (Function f : funcs) {
            if (monitor.isCancelled() || done >= maxFuncs) {
                break;
            }
            long key = f.getEntryPoint().getOffset();
            StringBuilder sb = new StringBuilder();
            if (!first) {
                sb.append(",");
            }
            first = false;
            boolean lib = isLibraryLike(f);
            sb.append("\n{");
            sb.append("\"name\":").append(q(f.getName())).append(",");
            sb.append("\"addr\":").append(q(f.getEntryPoint().toString())).append(",");
            sb.append("\"lib\":").append(lib).append(",");
            sb.append("\"thunk\":").append(f.isThunk()).append(",");
            sb.append("\"external\":").append(f.isExternal()).append(",");
            sb.append("\"callers\":").append(callers.containsKey(key) ? callers.get(key) : 0).append(",");
            sb.append("\"instr\":").append(instrCount.containsKey(key) ? instrCount.get(key) : 0).append(",");

            Set<String> apis = apiRefs.get(key);
            sb.append("\"apis\":[");
            if (apis != null) {
                boolean f2 = true;
                for (String a : apis) {
                    if (!f2) {
                        sb.append(",");
                    }
                    f2 = false;
                    sb.append(q(a));
                }
            }
            sb.append("],\"strings\":[");
            Set<String> strs = strRefs.get(key);
            if (strs != null) {
                boolean f2 = true;
                for (String a : strs) {
                    if (!f2) {
                        sb.append(",");
                    }
                    f2 = false;
                    sb.append(q(a));
                }
            }
            sb.append("],\"callees\":[");
            try {
                Set<Function> cs = f.getCalledFunctions(monitor);
                boolean f2 = true;
                int c = 0;
                for (Function cf : cs) {
                    if (c++ > 60) {
                        break;
                    }
                    if (!f2) {
                        sb.append(",");
                    }
                    f2 = false;
                    sb.append(q(cf.getName()));
                }
            } catch (Exception ignore) {
                // 调用关系解析失败不影响主流程
            }
            sb.append("]");

            // 库函数体不再送模型，只保留元数据，节省上下文
            if (!lib && !f.isExternal() && !f.isThunk()) {
                String code = "";
                try {
                    DecompileResults res = ifc.decompileFunction(f, 45, monitor);
                    if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                        code = res.getDecompiledFunction().getC();
                    }
                } catch (Exception ignore) {
                    code = "";
                }
                if (code.length() > maxCode) {
                    code = code.substring(0, maxCode) + "\n/* ... truncated ... */";
                }
                sb.append(",\"code\":").append(q(code));
                done++;
            }
            sb.append("}");
            w.print(sb.toString());
            if (done % 50 == 0) {
                println("导出进度: " + done + " / " + maxFuncs);
            }
        }
        w.println("\n]}");
        w.close();
        println("ghidra.json 完成，导出伪码函数数: " + done);
    }

    private boolean isLibraryLike(Function f) {
        String ns = f.getParentNamespace() == null ? "" : f.getParentNamespace().getName();
        if (ns != null && ns.toLowerCase().contains("library")) {
            return true;
        }
        String n = f.getName().toLowerCase();
        return n.startsWith("__") || n.startsWith("_crt") || n.startsWith("crt_")
                || n.startsWith("fid_") || n.startsWith("unwind");
    }

    private int countLibraryLike(List<Function> funcs) {
        int n = 0;
        for (Function f : funcs) {
            if (isLibraryLike(f)) {
                n++;
            }
        }
        return n;
    }
}