import sys
import r2pipe

_r2 = None
_av_lines = None
_jmp_map = None
_jne_map = None
_cs_cache = {}
_vt_cache = {}


def _build_insn_map(out):
    mapping = {}
    for line in out.strip().splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            target = parts[-1].lower()
            if target.startswith("0x") and target not in mapping:
                mapping[target] = line
    return mapping


def _get_r2():
    global _r2, _av_lines, _jmp_map, _jne_map
    if _r2 is None:
        bFile = str(sys.argv[1]) + str(sys.argv[2])
        _r2 = r2pipe.open(bFile)
        _r2.cmd("aaa")
        _r2.cmd("e scr.utf8=false")
        _r2.cmd("e scr.color=false")
        _av_lines = _r2.cmd("av").strip().split('\n')
        _jmp_map = _build_insn_map(_r2.cmd("/aF jmp "))
        _jne_map = _build_insn_map(_r2.cmd("/aF jne "))
    return _r2


def _parse_addr(line):
    tok = line.strip().lstrip('|│┌└ ').strip().split(' ')[0]
    return int(tok, 16)


def fixCS(query):
    if query in _cs_cache:
        return _cs_cache[query]
    res = query
    r2 = _get_r2()
    q_hex = hex(query).lower()

    item = _jmp_map.get(q_hex)
    if item:
        res = _parse_addr(item)
    else:
        item = _jne_map.get(q_hex)
        if item:
            pd_out = r2.cmd("pd -1 @ " + q_hex)
            if pd_out.strip():
                res = _parse_addr(pd_out.strip().splitlines()[-1])

    _cs_cache[query] = res
    return res


def fixVTable(query):
    if query in _vt_cache:
        return _vt_cache[query]
    res = query
    mind = 1000
    _get_r2()

    for item in _av_lines:
        if ('Vtable Found at ' in item):
            vt = int(item.split('Vtable Found at')[1], 16)
            if ((vt - query) > 0 and (vt - query) < mind):
                mind = vt - query
                res = vt

    _vt_cache[query] = res
    return res

def main():
    tagLabelMap = dict()
    osCFG = dict()
    csCFG = dict()
    ciCFG = dict()

    bFile = str(sys.argv[1]) + "dump_table.bin"
    with open(bFile, 'r') as fp:
        rLine = fp.readline()
        while rLine:
            if (rLine[0] == ' ' and len(rLine.strip().split(' ')) >= 7):
                items = rLine.strip().split(' ')
                tag = (str(items[2][::-1]) + str(items[1][::-1]))
                tag = ''.join(
                    [tag[x:x + 2][::-1] for x in range(0, len(tag), 2)])
                label = (str(items[4][::-1]) + str(items[3][::-1]))
                label = ''.join(
                    [label[x:x + 2][::-1] for x in range(0, len(label), 2)])
                tagLabelMap[int(tag, 16)] = int(label, 16)
            rLine = fp.readline()
    fp.close()

    eFile = str(sys.argv[1]) + "stats.bin"
    with open(eFile, 'r') as fp:
        eLine = fp.readline()
        while eLine:
            items = eLine.strip().split('\t')
            if (items[0] == '2'):
                target_tag = int(items[3], 10)
                if target_tag not in tagLabelMap:
                    eLine = fp.readline()
                    continue
                if (len(items) == 6):
                    ctx_tag = int(items[5], 10)
                    if ctx_tag not in tagLabelMap:
                        eLine = fp.readline()
                        continue
                    key = (items[1], items[2], int(items[4], 10),
                           fixCS(tagLabelMap[ctx_tag]))
                else:
                    key = (items[1], items[2], int(items[4], 10), 0)

                if (not key in osCFG):
                    osCFG[key] = []
                if(items[1] == '1'):
                    osCFG[key].append(tagLabelMap[target_tag])
                else:
                    osCFG[key].append(fixVTable(tagLabelMap[target_tag]))
            if (items[0] == '3'):
                target_tag = int(items[3], 10)
                if target_tag not in tagLabelMap:
                    eLine = fp.readline()
                    continue
                tmp = []
                tmp.append(items[1])
                tmp.append(items[2])
                missing_ctx = False
                for x in range(4, len(items), 1):
                    ctx_tag = int(items[x], 10)
                    if ctx_tag not in tagLabelMap:
                        missing_ctx = True
                        break
                    tmp.append(fixCS(tagLabelMap[ctx_tag]))
                if missing_ctx:
                    eLine = fp.readline()
                    continue
                key = tuple(tmp)
                if (not key in csCFG):
                    csCFG[key] = []

                csCFG[key].append(tagLabelMap[target_tag])

            if (items[0] == '4'):
                target_tag = int(items[3], 10)
                if target_tag not in tagLabelMap:
                    eLine = fp.readline()
                    continue
                key = (items[1], items[2])
                if (not key in ciCFG):
                    ciCFG[key] = []
                if(items[1] == '1'):
                    ciCFG[key].append(tagLabelMap[target_tag])
                else:
                    ciCFG[key].append(fixVTable(tagLabelMap[target_tag]))

            eLine = fp.readline()
    fp.close()

    osChoice = dict()
    csChoice = dict()
    ciChoice = dict()

    for k, v in ciCFG.items():
        ototal = 0
        ocount = 0
        itotal = 0
        icount = 0
        osChoice[k] = 9999
        csChoice[k] = 9999
        ciChoice[k] = 9999

        for ok, ov in osCFG.items():
            if (k[1] == ok[1]):
                ototal += len(set(ov))
                ocount += 1
        if (ocount > 0):
            osChoice[k] = ((float)(ototal) / (float)(ocount))

        ctotal = 0
        ccount = 0
        for ck, cv in csCFG.items():
            if (k[1] == ck[1]):
                ctotal += len(set(cv))
                ccount += 1
        if (ccount > 0):
            csChoice[k] = ((float)(ctotal) / (float)(ccount))

        itotal += len(set(v))
        icount += 1
        if (icount > 0):
            ciChoice[k] = ((float)(itotal) / (float)(icount))

    fChoice = dict()
    for k, v in ciCFG.items():
        if (ciChoice[k] <= osChoice[k] and ciChoice[k] <= csChoice[k]):
            fChoice[k] = 1
        elif (osChoice[k] < csChoice[k] and osChoice[k] < ciChoice[k]):
            fChoice[k] = 2
        elif (csChoice[k] <= osChoice[k] and csChoice[k] < ciChoice[k]):
            fChoice[k] = 3

    osFile = str(sys.argv[1]) + "osCFG.bin"
    # cpoint, origin, originctx, target
    fw = open(osFile, "w")
    for k, v in osCFG.items():
        if (fChoice.get((k[0], k[1])) == 2):
            for item in v:
                fw.write(
                    str(k[0]) + '\t' + str(k[1]) + '\t' + str(k[2]) + '\t' +
                    str(k[3]) + '\t' + str(item) + '\n')
    fw.close()

    cs1File = str(sys.argv[1]) + "cs1CFG.bin"
    cs2File = str(sys.argv[1]) + "cs2CFG.bin"
    cs3File = str(sys.argv[1]) + "cs3CFG.bin"
    fw1 = open(cs1File, "w")
    fw2 = open(cs2File, "w")
    fw3 = open(cs3File, "w")

    for k, v in csCFG.items():
        if (fChoice.get((k[0], k[1])) == 3):
            ctx = ''
            c = 0
            for ii in k:
                if (c > 5):
                    break
                ctx += (str(ii) + '\t')
                c += 1

            for item in v:
                if (len(k) == 3):
                    fw1.write(ctx + '\t' + str(item) + '\n')
                elif (len(k) == 4):
                    fw2.write(ctx + '\t' + str(item) + '\n')
                else:
                    fw3.write(ctx + '\t' + str(item) + '\n')
    fw1.close()
    fw2.close()
    fw3.close()

    ciFile = str(sys.argv[1]) + "ciCFG.bin"
    fw = open(ciFile, "w")
    for k, v in ciCFG.items():
        if (fChoice[(k[0], k[1])] == 1):
            for item in v:
                fw.write(
                    str(k[0]) + '\t' + str(k[1]) + '\t' + str(item) + '\n')
    fw.close()

    if _r2 is not None:
        _r2.quit()


if (__name__ == '__main__'):
    main()
