#!/usr/bin/env python3
"""Robô de vendas do Painel Gerencial (roda no GitHub Actions, sem o PC do Igor ligado).

Lê o painel público do Vitrúvio, mapeia cada unidade para a concessionária do dashboard e grava vendas.json,
CRIPTOGRAFADO com a mesma senha e o mesmo sal do painel (painel.json). O log é público: só imprime contagens, nunca valores.
"""
import base64, csv, hashlib, hmac, html, io, json, os, re, subprocess, sys, unicodedata, urllib.request
from datetime import datetime
from zoneinfo import ZoneInfo
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

URL = os.environ.get('VITRUVIO_URL', '')
SENHA = os.environ.get('PAINEL_SENHA', '')
if not URL or not SENHA:
    sys.exit('Faltam os segredos VITRUVIO_URL e/ou PAINEL_SENHA.')


def norm(s):
    s = unicodedata.normalize('NFD', s)
    s = ''.join(c for c in s if unicodedata.category(c) != 'Mn')
    return re.sub(r'[^A-Z0-9]', '', s.upper())


# nome da unidade no Vitrúvio (sem o código final) -> nome da concessionária no dashboard
MAPA = {
    'ABSOLUTA - BAIXADA': 'ABSOLUTA BAIXADA', 'ABSOLUTA - IMIRIM': 'ABSOLUTA IMIRIM', 'AMANTINI': 'AMANTINNI',
    'COTAC': 'COTAC', 'GRACIANO': 'GRACIANO', 'GUIAUTO': 'GUIAUTO', 'LAGOA NORTE': 'LAGOA NORTE', 'MARKA': 'MARKA',
    'MCV': 'MCV VALADARES', 'PEDRAGON DF': 'PEDRAGON BANDEIRANTES', 'NOVA SP': 'NOVA', 'PRIMARCA SP': 'PRIMARCA',
    'SIMCAUTO': 'SIMCAUTO', 'TAUBATÉ': 'TAUBATÉ', 'VESSA - VILA VELHA': 'VESSA- VILA VELHA', 'PIANNA': 'PIANNA',
}
MAPAN = {norm(k): v for k, v in MAPA.items()}
MESES = ['Jan', 'Fev', 'Mar', 'Abr', 'Mai', 'Jun', 'Jul', 'Ago', 'Set', 'Out', 'Nov', 'Dez']


def to_num(s):
    s = re.sub(r'[^\d,.\-]', '', s or '')
    if ',' in s:
        s = s.replace('.', '').replace(',', '.')
    elif re.fullmatch(r'-?\d{1,3}(\.\d{3})+', s):
        s = s.replace('.', '')
    try:
        return float(s)
    except ValueError:
        return None


def ler_painel():
    for tent in range(1, 4):
        try:
            r = subprocess.run(['google-chrome', '--headless=new', '--no-sandbox', '--disable-gpu', '--virtual-time-budget=20000',
                                '--dump-dom', URL], capture_output=True, text=True, timeout=150)
            dom = r.stdout
        except subprocess.TimeoutExpired:
            dom = ''
        unidades, total, dia = {}, None, None
        for tr in re.findall(r'(?s)<tr[^>]*>(.*?)</tr>', dom):
            cel = [re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]+>', '', c))).strip()
                   for c in re.findall(r'(?s)<t[dh][^>]*>(.*?)</t[dh]>', tr)]
            if len(cel) >= 3 and re.match(r'^VENDAS\s*DO\s*DIA', cel[1]):
                dia = to_num(cel[2])
            if len(cel) >= 5:
                m = re.match(r'^\d+\s*\|\s*(.+?)\s*[-–]\s*[0-9A-Z]{3}$', cel[0])
                if m:
                    unidades[norm(m.group(1))] = {'cotas': to_num(cel[2]), 'credito': to_num(cel[3])}
                elif cel[0] == 'TOTAL':
                    total = {'cotas': to_num(cel[2]), 'credito': to_num(cel[3])}
        print(f'tentativa {tent}: {len(unidades)} unidades no painel; TOTAL: {total is not None}')
        if len(unidades) >= 10 and total:
            return unidades, total, dia
    sys.exit('Leitura insuficiente do painel do Vitruvio (menos de 10 unidades).')


def derivar(salt, iteracoes):
    bits = hashlib.pbkdf2_hmac('sha256', SENHA.encode('utf-8'), salt, iteracoes, 64)
    return bits[:32], bits[32:]


def cifrar(obj, salt, iteracoes):
    ak, mk = derivar(salt, iteracoes)
    iv = os.urandom(16)
    pad = padding.PKCS7(128).padder()
    dados = pad.update(json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode('utf-8')) + pad.finalize()
    enc = Cipher(algorithms.AES(ak), modes.CBC(iv)).encryptor()
    ct = enc.update(dados) + enc.finalize()
    mac = hmac.new(mk, iv + ct, hashlib.sha256).digest()
    b = lambda x: base64.b64encode(x).decode()
    return {'salt': b(salt), 'iv': b(iv), 'ct': b(ct), 'mac': b(mac), 'iter': iteracoes}


def decifrar(P):
    salt, iv, ct, mac = (base64.b64decode(P[k]) for k in ('salt', 'iv', 'ct', 'mac'))
    ak, mk = derivar(salt, int(P['iter']))
    if not hmac.compare_digest(hmac.new(mk, iv + ct, hashlib.sha256).digest(), mac):
        return None
    dec = Cipher(algorithms.AES(ak), modes.CBC(iv)).decryptor()
    pad = padding.PKCS7(128).unpadder()
    return json.loads((pad.update(dec.update(ct) + dec.finalize()) + pad.finalize()).decode('utf-8'))


# ---- Planilha do Google do Marketing (conversão, canais e gasto de campanha) ----
# Mesmas regras da rotina do computador (Atualizar-Conversao.ps1 e aba Campanha do dashboard). O endereço da planilha vem de
# robo/config.json, criptografado com a senha do painel (este repositório é público).
MAPA_IND = {   # concessionária do dashboard -> unidades na aba CONVERSAO_IND
    'ABSOLUTA BAIXADA': ['ABSOLUTA - SANTOS', 'ABSOLUTA - PRAIA GRANDE'], 'ABSOLUTA IMIRIM': ['ABSOLUTA - IMIRIM'], 'AMANTINNI': ['AMANTINI'],
    'COTAC': ['COTAC - MOGI'], 'GRACIANO': ['GRACIANO'], 'GUIAUTO': ['GUIAUTO'], 'LAGOA NORTE': ['LAGOA - NORTE'], 'MARKA': ['MARKA'],
    'MCV VALADARES': ['MCV - GV', 'MCV - MANHUAÇU'], 'PEDRAGON BANDEIRANTES': ['PEDRAGON DF - BRASILIA'], 'NOVA': ['NOVA - SP'], 'PRIMARCA': ['PRIMARCA'],
    'SIMCAUTO': ['SIMCAUTO'], 'TAUBATÉ': ['TAUBATE'], 'VESSA- VILA VELHA': ['VESSA - VILA VELHA'], 'PIANNA': ['PIANNA'],
}
MAPA_GASTO = {   # concessionária do dashboard -> nomes na aba CONCESSIONÁRIAS
    'ABSOLUTA BAIXADA': ['ABSOLUTA - SANTOS', 'ABSOLUTA - PRAIA GRANDE'], 'ABSOLUTA IMIRIM': ['ABSOLUTA - IMIRIM'], 'AMANTINNI': ['AMANTINI'],
    'COTAC': ['COTAC - MOGI', 'COTAC - SUZANO'], 'GRACIANO': ['GRACIANO'], 'GUIAUTO': ['GUIAUTO'], 'LAGOA NORTE': ['LAGOA NORTE'], 'MARKA': ['MARKA'],
    'MCV VALADARES': ['MCV - GOVERNADOR VALADARES', 'MCV - MANHUAÇU'], 'PEDRAGON BANDEIRANTES': ['PEDRAGON DF'], 'NOVA': ['NOVA'], 'PRIMARCA': ['PRIMARCA'],
    'SIMCAUTO': ['SIMCAUTO'], 'TAUBATÉ': ['TAUBATÉ'], 'VESSA- VILA VELHA': ['VESSA'], 'PIANNA': ['PIANNA'],
}
MESES_LONGOS = ['JANEIRO', 'FEVEREIRO', 'MARCO', 'ABRIL', 'MAIO', 'JUNHO', 'JULHO', 'AGOSTO', 'SETEMBRO', 'OUTUBRO', 'NOVEMBRO', 'DEZEMBRO']


def num_g(s):   # "R$ 5.894,91" -> 5894.91; "0,00%" -> 0.0; vazio ou texto -> 0.0
    x = re.sub(r'[^0-9,\-]', '', s or '').replace(',', '.')
    return float(x) if re.fullmatch(r'-?\d+(\.\d+)?', x) else 0.0


def cel_g(linha, k):
    return linha[k].strip() if k is not None and k < len(linha) else ''


def mes_rotulo(txt):
    n, ano = norm(txt or ''), re.search(r'20\d\d', txt or '')
    for i, m in enumerate(MESES_LONGOS):
        if ano and m in n:
            return f'{MESES[i]}/{ano.group(0)[2:]}'
    return None


def baixar_csv(planilha, gid):
    u = f'https://docs.google.com/spreadsheets/d/{planilha}/export?format=csv&gid={gid}'
    with urllib.request.urlopen(urllib.request.Request(u, headers={'User-Agent': 'Mozilla/5.0'}), timeout=60) as r:
        txt = r.read().decode('utf-8')
    if txt.lstrip()[:1] == '<':
        raise ValueError('a planilha respondeu uma página, não os dados')
    return list(csv.reader(io.StringIO(txt)))


def ler_conversao(linhas):
    unid = {}
    for i in range(1, len(linhas)):
        r, cab = linhas[i], linhas[i - 1]
        nome = cel_g(r, 1)
        if not nome or re.match(r'^(CONCESSION|%|TOTAL)', nome, re.I) or not re.search('CONCESSION', cel_g(cab, 1), re.I):
            continue
        col = {}
        for k in range(2, min(len(cab), 16)):
            t = norm(cab[k])
            if not t: continue
            if 'PUXADOS' in t: col['puxados'] = k
            elif 'REMALHO' in t: col['rem'] = k
            elif 'PRESENCIAL' in t or 'SHOWROOM' in t: col['pres'] = k
            elif 'PARTICULAR' in t: col['part'] = k
            elif 'INDICA' in t: col['ind'] = k
            elif 'CONVERS' in t: col['conv'] = k
            elif 'TOTAL' in t: col['total'] = k
            elif 'LEAD' in t: col['lead'] = k
        falta = [k for k in ('lead', 'pres', 'part', 'ind', 'total', 'puxados', 'conv') if k not in col]
        if falta:
            raise ValueError('aba CONVERSAO_IND mudou de formato: faltam colunas ' + ', '.join(falta))
        unid[norm(nome)] = {k: num_g(cel_g(r, c)) for k, c in col.items()}
    res = {}
    for nome, nomes in MAPA_IND.items():
        us = [unid[norm(x)] for x in nomes if norm(x) in unid]
        if not us: continue
        s = lambda k: sum(x.get(k, 0.0) for x in us)
        v, rem, ind, part, pres, leads = s('lead'), s('rem'), s('ind'), s('part'), s('pres'), s('puxados')
        st = v + rem + ind + part + pres
        p = lambda x: round(x / st, 4) if st > 0 else 0.0
        taxa = us[0]['conv'] / 100 if len(us) == 1 else (round(v / leads, 4) if leads > 0 else 0.0)
        res[nome] = {'taxa': taxa, 'leadsVendas': p(v), 'remalho': p(rem), 'indic': p(ind), 'partic': p(part), 'presenc': p(pres), 'vLead': v, 'vRem': rem,
                     'qt': {'leadsVendas': v, 'remalho': rem, 'indic': ind, 'partic': part, 'presenc': pres, 'total': s('total')}}
    if len(res) < 10:
        raise ValueError(f'só {len(res)} concessionárias na aba CONVERSAO_IND')
    return res


def ler_gasto(linhas):
    cab = next((i for i, r in enumerate(linhas[:8]) if norm(cel_g(r, 1)).startswith('CONCESSION') and norm(cel_g(r, 2)).startswith('CIDADE')), None)
    if cab is None:
        raise ValueError('cabeçalho da aba CONCESSIONÁRIAS não encontrado')
    col = {norm(t): k for k, t in reversed(list(enumerate(linhas[cab]))) if norm(t)}
    nomes = {'ant': 'VALORGASTOMESANTERIOR', 'cpl': 'CPLMESANTERIOR', 'leads': 'LEADSRECEBIDOSEMCAMPANHA', 'atual': 'VALORGASTOEMCAMPANHA'}
    falta = [v for v in nomes.values() if v not in col]
    if falta:
        raise ValueError('aba CONCESSIONÁRIAS mudou de formato: faltam ' + ', '.join(falta))
    c, por = {k: col[v] for k, v in nomes.items()}, {}
    for r in linhas[cab + 1:]:
        n = cel_g(r, 1)
        if not n: continue
        if re.match('CONCESSION', n, re.I): break
        ant, cpl = num_g(cel_g(r, c['ant'])), num_g(cel_g(r, c['cpl']))
        por[norm(n)] = {'ant': ant, 'atual': num_g(cel_g(r, c['atual'])), 'leads': num_g(cel_g(r, c['leads'])), 'leadsAnt': ant / cpl if cpl > 0 else 0.0}
    res = {}
    for nome, ns in MAPA_GASTO.items():
        us = [por[norm(x)] for x in ns if norm(x) in por]
        if us: res[nome] = {k: round(sum(x[k] for x in us), 2) for k in ('ant', 'atual', 'leads', 'leadsAnt')}
    if len(res) < 10:
        raise ValueError(f'só {len(res)} concessionárias na aba CONCESSIONÁRIAS')
    data = next((m.group(0) for r in linhas[:cab + 1] for x in r for m in [re.fullmatch(r'\s*(\d{2}/\d{2}/\d{4})\s*', x)] if m), '').strip()
    orc = next((num_g(cel_g(r, k + 1)) for r in linhas[:cab + 1] for k, x in enumerate(r) if norm(x) == 'ORCAMENTOAPROVADO'), None)
    return {'origem': data, 'orcamento': orc or None, 'linhas': res}


def ler_google(agora, ant):
    """Devolve {'conv': ..., 'camp': ...}. Se algo falhar, mantém o que já estava publicado: a venda nunca para por causa do Google."""
    velho = (ant or {}).get('google') or {}
    try:
        cfg = decifrar(json.load(open('robo/config.json', encoding='utf-8')))
        if not cfg: raise ValueError('config.json não abre com a senha atual')
        hora = agora.strftime('%Y-%m-%d %H:%M')
        conc, ind = baixar_csv(cfg['planilha'], cfg['gidConc']), baixar_csv(cfg['planilha'], cfg['gidInd'])
        mes = mes_rotulo(cel_g(conc[1], 1)) or f'{MESES[agora.month - 1]}/{agora:%y}'
    except Exception as e:
        print(f'Google não lido ({type(e).__name__}); mantida a leitura anterior.')
        return velho
    novo = dict(velho)
    for chave, ler in (('conv', lambda: {'dados': ler_conversao(ind)}), ('camp', lambda: ler_gasto(conc))):
        try:
            d = {'mes': mes, **ler()}
            va = velho.get(chave) or {}
            igual = {k: v for k, v in va.items() if k not in ('lido', 'mudou')} == d
            novo[chave] = {**d, 'lido': hora, 'mudou': va['mudou'] if igual and va.get('mudou') else hora}
            print(f"Google {chave}: {len(d.get('dados') or d.get('linhas'))} concessionárias, mês {mes}.")
        except Exception as e:
            print(f'Google {chave} não lido ({type(e).__name__}); mantida a leitura anterior.')
    return novo


def sem_hora(g):
    return {k: {a: b for a, b in v.items() if a not in ('lido', 'mudou')} for k, v in (g or {}).items()}

def main():
    # sal e iterações do painel principal (públicos): a mesma chave abre painel.json e vendas.json
    try:
        P = json.load(open('painel.json', encoding='utf-8'))
        salt, iteracoes = base64.b64decode(P['salt']), int(P['iter'])
    except Exception as e:
        sys.exit(f'painel.json indisponível para obter o sal ({type(e).__name__}).')

    unidades, total, dia = ler_painel()
    mapeadas = {MAPAN[k]: v for k, v in unidades.items() if k in MAPAN and v['cotas'] is not None and v['credito'] is not None}
    print(f'unidades mapeadas para o dashboard: {len(mapeadas)}')
    if len(mapeadas) < 10:
        sys.exit('Mapeamento insuficiente (menos de 10 concessionárias).')

    agora = datetime.now(ZoneInfo('America/Sao_Paulo'))
    ant = None
    if os.path.exists('vendas.json'):
        try:
            ant = decifrar(json.load(open('vendas.json', encoding='utf-8')))
        except Exception:
            ant = None
    obj = {'lido': agora.strftime('%Y-%m-%d %H:%M'), 'mes': f'{MESES[agora.month - 1]}/{agora:%y}', 'n': len(unidades),
           'total': total, 'dia': dia, 'unidades': mapeadas, 'google': ler_google(agora, ant)}

    # nada mudou? então só regrava 1 vez por hora, para a hora da leitura no painel continuar verdadeira (evita commits à toa)
    try:
        if ant and all(ant.get(k) == obj[k] for k in ('mes', 'total', 'dia', 'unidades')) and sem_hora(ant.get('google')) == sem_hora(obj['google']) \
                and 0 <= (agora.replace(tzinfo=None) - datetime.strptime(ant['lido'], '%Y-%m-%d %H:%M')).total_seconds() < 55 * 60:
            print('Sem mudança; vendas.json mantido.')
            return
    except Exception:
        pass
    json.dump(cifrar(obj, salt, iteracoes), open('vendas.json', 'w', encoding='utf-8'))
    print(f"vendas.json atualizado ({len(mapeadas)} concessionárias, mês {obj['mes']}).")


if __name__ == '__main__':
    main()
