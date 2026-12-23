#!/usr/bin/env python3
"""URnetwork 家宽节点定向抽取 + 自动巡检 + Clash 托管订阅。
账号 API Key 只保存在数据目录的 keys.json 和内存中。订阅文件包含连接所需的代理凭据。"""
import json, os, sqlite3, subprocess, threading, time, random, re, ssl, socket, math, select, base64, binascii
import secrets as pysecrets
import tempfile, ipaddress, hashlib, hmac, shutil, collections
from http.client import HTTPException
from http.cookies import SimpleCookie, CookieError
from contextlib import contextmanager, suppress
import urllib.request, urllib.error, urllib.parse
from datetime import datetime, timezone, timedelta
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from concurrent.futures import ThreadPoolExecutor

STATIC_DIR = os.path.dirname(os.path.abspath(__file__))
BASE = os.environ.get('URNODE_HOME', '/opt/urnode')
API = 'https://api.bringyour.com'
DB_PATH = f'{BASE}/urnode.db'
# 容器平台会给出 PORT 和 ALTARE_URL，显式设置的 URNODE_* 优先
PORT = int(os.environ.get('URNODE_PORT') or os.environ.get('PORT') or '18300')
PUBLIC_BASE = (os.environ.get('URNODE_PUBLIC') or os.environ.get('ALTARE_URL') or f'http://127.0.0.1:{PORT}').rstrip('/')
# 控制台证书到期提醒用的域名，默认取 URNODE_PUBLIC 的主机名
CERT_DOMAIN = os.environ.get('URNODE_CERT_DOMAIN') or (urllib.parse.urlsplit(PUBLIC_BASE).hostname or '')

# 账号通过控制台「接入新号」添加，保存在数据库 settings.extra_accounts 中。
VERSION = '1.4.7'
REPO = 'masterli0312/urnode'
DEFAULT_ACCOUNTS = []
LOCKED = set()
# 国家/地区：(两位代码, 中文名, URnetwork 中的名称)。加拿大的槽位用 can，ca 一直是加州。
COUNTRIES = (
    ('hk', '香港', 'Hong Kong'), ('tw', '台湾', 'Taiwan'), ('sg', '新加坡', 'Singapore'), ('jp', '日本', 'Japan'),
    ('tr', '土耳其', 'Türkiye'), ('fr', '法国', 'France'), ('au', '澳洲', 'Australia'),
    ('gb', '英国', 'United Kingdom'), ('nl', '荷兰', 'The Netherlands'), ('us', '美国', 'United States'),
    ('ca', '加拿大', 'Canada'), ('de', '德国', 'Germany'), ('kr', '韩国', 'South Korea'),
    ('se', '瑞典', 'Sweden'), ('ch', '瑞士', 'Switzerland'), ('es', '西班牙', 'Spain'), ('it', '意大利', 'Italy'),
    ('be', '比利时', 'Belgium'), ('pt', '葡萄牙', 'Portugal'), ('ie', '爱尔兰', 'Ireland'), ('at', '奥地利', 'Austria'),
    ('dk', '丹麦', 'Denmark'), ('no', '挪威', 'Norway'), ('fi', '芬兰', 'Finland'), ('is', '冰岛', 'Iceland'),
    ('lu', '卢森堡', 'Luxembourg'), ('pl', '波兰', 'Poland'), ('cz', '捷克', 'Czechia'), ('sk', '斯洛伐克', 'Slovakia'),
    ('hu', '匈牙利', 'Hungary'), ('ro', '罗马尼亚', 'Romania'), ('bg', '保加利亚', 'Bulgaria'), ('gr', '希腊', 'Greece'),
    ('hr', '克罗地亚', 'Croatia'), ('si', '斯洛文尼亚', 'Slovenia'), ('rs', '塞尔维亚', 'Serbia'),
    ('mk', '北马其顿', 'North Macedonia'), ('al', '阿尔巴尼亚', 'Albania'), ('cy', '塞浦路斯', 'Cyprus'),
    ('lt', '立陶宛', 'Lithuania'), ('lv', '拉脱维亚', 'Latvia'), ('ee', '爱沙尼亚', 'Estonia'),
    ('ua', '乌克兰', 'Ukraine'), ('md', '摩尔多瓦', 'Moldova'), ('by', '白俄罗斯', 'Belarus'), ('ru', '俄罗斯', 'Russia'),
    ('th', '泰国', 'Thailand'), ('vn', '越南', 'Vietnam'), ('my', '马来西亚', 'Malaysia'), ('ph', '菲律宾', 'Philippines'),
    ('id', '印度尼西亚', 'Indonesia'), ('kh', '柬埔寨', 'Cambodia'), ('mo', '澳门', 'Macao'), ('in', '印度', 'India'),
    ('pk', '巴基斯坦', 'Pakistan'), ('bd', '孟加拉国', 'Bangladesh'), ('lk', '斯里兰卡', 'Sri Lanka'),
    ('np', '尼泊尔', 'Nepal'), ('uz', '乌兹别克斯坦', 'Uzbekistan'), ('tj', '塔吉克斯坦', 'Tajikistan'),
    ('tm', '土库曼斯坦', 'Turkmenistan'), ('nz', '新西兰', 'New Zealand'), ('ae', '阿联酋', 'United Arab Emirates'),
    ('sa', '沙特', 'Saudi Arabia'), ('qa', '卡塔尔', 'Qatar'), ('il', '以色列', 'Israel'), ('iq', '伊拉克', 'Iraq'),
    ('ir', '伊朗', 'Iran'), ('eg', '埃及', 'Egypt'), ('ma', '摩洛哥', 'Morocco'), ('dz', '阿尔及利亚', 'Algeria'),
    ('ng', '尼日利亚', 'Nigeria'), ('za', '南非', 'South Africa'), ('sc', '塞舌尔', 'Seychelles'),
    ('mx', '墨西哥', 'Mexico'), ('br', '巴西', 'Brazil'), ('ar', '阿根廷', 'Argentina'), ('cl', '智利', 'Chile'),
    ('co', '哥伦比亚', 'Colombia'), ('pe', '秘鲁', 'Peru'), ('cr', '哥斯达黎加', 'Costa Rica'),
    ('hn', '洪都拉斯', 'Honduras'), ('tt', '特立尼达和多巴哥', 'Trinidad and Tobago'),
)
COUNTRY_ALIASES = {
    'us': ('usa', 'united states of america'), 'tr': ('turkey', 'turkiye'), 'nl': ('netherlands',),
    'gb': ('uk', 'great britain', 'england'), 'hk': ('hong kong sar china',), 'tw': ('taiwan, province of china',),
    'kr': ('korea', 'republic of korea'), 'mo': ('macau', 'macao sar china'), 'cz': ('czech republic',),
    'ru': ('russian federation',), 'vn': ('viet nam',),
}
SLOT_CC = {'can' if cc == 'ca' else cc: cc.upper() for cc, _, _ in COUNTRIES}
SLOT_SHORT = {'east': '美东', 'ca': '加州',
              **{'can' if cc == 'ca' else cc: zh for cc, zh, _ in COUNTRIES}, 'general': '家宽'}
SLOT_LABEL = {**{k: v + '家宽' for k, v in SLOT_SHORT.items()}, 'general': '通用家宽', 'hawaii_locked': '夏威夷保留'}
SLOT_TARGET = {k: k.upper() for k in SLOT_SHORT if k != 'general'}
TARGET_TO_SLOT = {v: k for k, v in SLOT_TARGET.items()}
SLOT_COUNTRY_MATCH = {'can' if cc == 'ca' else cc: (cc, en.lower(), *COUNTRY_ALIASES.get(cc, ()))
                      for cc, _, en in COUNTRIES}
# 实测：地区 -> (家宽抽了几次, 抽到几条, 平均几秒一条, 低延迟抽了几次, 抽到几条, 延迟, 以前抽到过：2 家宽 1 低延迟)。
# 由 python tools/data.py --app 生成
MEASURED = {
    'east': (83, 2, 1608, 28, 15, 318, 2),
    'ca': (85, 17, 133, 29, 23, 207, 2),
    'hk': (85, 12, 213, 28, 11, 352, 2),
    'tw': (82, 82, 39, 28, 10, 319, 2),
    'sg': (87, 0, 0, 29, 10, 331, 1),
    'jp': (84, 3, 1069, 30, 1, 356, 2),
    'tr': (82, 40, 66, 29, 5, 398, 2),
    'fr': (83, 32, 90, 29, 11, 318, 2),
    'au': (82, 77, 47, 29, 8, 438, 2),
    'gb': (82, 39, 71, 28, 12, 340, 2),
    'nl': (83, 49, 57, 28, 15, 314, 2),
    'us': (271, 72, 108, 29, 15, 253, 2),
    'can': (84, 0, 0, 30, 3, 304, 1),
    'de': (87, 27, 146, 29, 10, 345, 2),
    'kr': (84, 12, 210, 30, 7, 826, 2),
    'se': (56, 0, 0, 19, 6, 331, 1),
    'ch': (58, 1, 1880, 19, 1, 346, 2),
    'es': (82, 5, 448, 30, 11, 326, 2),
    'it': (87, 14, 165, 29, 7, 436, 2),
    'be': (57, 7, 229, 17, 2, 337, 2),
    'pt': (55, 55, 38, 17, 5, 355, 2),
    'ie': (57, 2, 785, 18, 0, 394, 2),
    'at': (60, 1, 1631, 19, 1, 356, 2),
    'dk': (58, 0, 0, 17, 1, 396, 1),
    'no': (55, 49, 40, 17, 5, 335, 2),
    'fi': (57, 33, 54, 19, 6, 351, 2),
    'is': (62, 0, 0, 18, 0, None, 1),
    'lu': (55, 0, 0, 17, 0, None, 0),
    'pl': (60, 10, 189, 18, 1, 676, 2),
    'cz': (55, 5, 300, 17, 0, 410, 2),
    'sk': (58, 12, 132, 17, 7, 341, 2),
    'hu': (57, 12, 144, 19, 2, 550, 2),
    'ro': (58, 36, 57, 18, 6, 378, 2),
    'bg': (58, 3, 480, 18, 2, 550, 2),
    'gr': (55, 46, 52, 17, 1, 441, 2),
    'hr': (55, 4, 420, 18, 0, 452, 2),
    'si': (6, 0, 0, 2, 0, None, 0),
    'rs': (55, 55, 35, 17, 0, 333, 2),
    'mk': (57, 0, 0, 18, 2, 373, 1),
    'al': (55, 1, 1733, 17, 0, 436, 2),
    'cy': (56, 48, 43, 18, 0, 420, 2),
    'lt': (56, 1, 1508, 18, 0, 379, 2),
    'lv': (55, 49, 43, 17, 4, 356, 2),
    'ee': (58, 0, 0, 17, 5, 325, 1),
    'ua': (54, 54, 42, 18, 5, 393, 2),
    'md': (59, 1, 1360, 17, 0, 559, 2),
    'by': (55, 16, 133, 14, 0, 472, 2),
    'ru': (56, 12, 163, 17, 0, 590, 2),
    'th': (82, 1, 2465, 30, 1, 420, 2),
    'vn': (84, 48, 60, 28, 8, 386, 2),
    'my': (82, 8, 281, 31, 6, 413, 2),
    'ph': (86, 25, 94, 29, 10, 332, 2),
    'id': (84, 1, 2555, 30, 6, 362, 2),
    'kh': (59, 0, 0, 18, 0, None, 1),
    'mo': (82, 0, 0, 28, 3, 305, 1),
    'in': (85, 2, 1248, 30, 7, 540, 2),
    'pk': (55, 0, 0, 15, 0, None, 0),
    'bd': (58, 0, 0, 18, 0, None, 0),
    'lk': (56, 0, 0, 17, 0, None, 0),
    'np': (57, 0, 0, 18, 0, None, 0),
    'tj': (56, 0, 0, 17, 0, None, 0),
    'tm': (55, 0, 0, 17, 0, None, 0),
    'nz': (55, 0, 0, 17, 0, None, 1),
    'ae': (83, 0, 0, 28, 0, None, 1),
    'sa': (54, 20, 82, 18, 0, 448, 2),
    'qa': (55, 0, 0, 17, 0, None, 0),
    'il': (56, 0, 0, 19, 0, None, 1),
    'iq': (0, 0, 0, 0, 0, None, 1),
    'ir': (28, 28, 36, 13, 0, 574, 2),
    'eg': (56, 0, 0, 14, 0, None, 0),
    'ma': (55, 0, 0, 17, 0, None, 1),
    'dz': (55, 53, 42, 18, 0, 385, 2),
    'ng': (56, 0, 0, 19, 0, None, 1),
    'za': (54, 0, 0, 17, 0, None, 0),
    'sc': (56, 0, 0, 18, 0, None, 0),
    'mx': (82, 61, 40, 28, 17, 240, 2),
    'br': (82, 3, 1813, 30, 5, 369, 2),
    'ar': (82, 79, 38, 28, 0, 354, 2),
    'cl': (55, 0, 0, 19, 0, None, 0),
    'co': (56, 0, 0, 18, 0, None, 1),
    'pe': (56, 0, 0, 19, 0, None, 0),
    'cr': (52, 0, 0, 17, 0, None, 0),
    'hn': (55, 43, 74, 17, 0, 464, 2),
    'tt': (55, 0, 0, 17, 1, 339, 1),
}
# 常见运营商：名字 -> (地区, AS 号, 名称里的关键词)。用来提示，也让中文名能对上英文登记名
ISPS = {
    '中华电信': ('tw', (3462,), ('chunghwa', 'hinet')), '台湾大哥大': ('tw', (9924,), ('taiwan fixed network',)),
    '远传': ('tw', (4780, 9674), ('far eastone', 'fareastone', 'digital united')), '凯擘': ('tw', (38841,), ('kbro',)),
    'So-net 台湾': ('tw', (18182,), ('so-net entertainment taiwan',)),
    '香港宽频': ('hk', (9269,), ('hong kong broadband',)), '网上行': ('hk', (4760,), ('hkt limited', 'pccw')),
    '环电 HGC': ('hk', (9304,), ('hgc global',)), '有线宽频': ('hk', (9908,), ('hk cable', 'i-cable')),
    'Comcast': ('us', (7922,), ('comcast',)), 'AT&T': ('us', (7018,), ('at&t',)), 'Verizon': ('us', (701,), ('verizon',)),
    'Spectrum': ('us', (20115, 20001, 12271, 11426, 11427, 10796, 11351), ('charter comm', 'spectrum')),
    'Cox': ('us', (22773,), ('cox comm',)), 'Frontier': ('us', (5650,), ('frontier comm',)),
    'NTT': ('jp', (4713,), ('ntt',)), 'SoftBank': ('jp', (17676,), ('softbank',)), 'KDDI': ('jp', (2516,), ('kddi',)),
    'KT': ('kr', (4766,), ('korea telecom',)), 'SK Broadband': ('kr', (9318,), ('sk broadband',)),
    'LG U+': ('kr', (3786, 17858), ('lg dacom', 'lg powercomm', 'lg uplus')),
    'Singtel': ('sg', (9506,), ('singtel',)), 'StarHub': ('sg', (4657, 55430), ('starhub',)), 'M1': ('sg', (17547,), ('m1 net', 'm1 limited')),
    'BT': ('gb', (2856,), ('british telecom',)), 'Sky': ('gb', (5607,), ('sky uk',)), 'Virgin Media': ('gb', (5089,), ('virgin media',)),
}
# home：住宅且纯净度达标。fast：不限住宅或机房，按实测延迟挑。
KINDS = ('home', 'fast')
# 所有流量先到 URnetwork 入口，所以只比较“入口之后”增加的延迟，与本程序装在哪里无关。
# 第 1 抽要求最严，之后每抽放宽一档，保证先挑快的，又不至于抽不到。
FAST_FIRST_MS, FAST_STEP_MS, FAST_KEEP_MS = 150, 50, 650


def matches_slot_region(slot, rec):
    return slot not in SLOT_CC or country_abbr_of(rec) == SLOT_CC[slot]

# 美东目标点：出口必须落在这个坐标附近（距离上限见 EAST_MAX_KM）且时区一致。
# 默认华盛顿特区，可用环境变量 URNODE_REF_LAT / URNODE_REF_LON / URNODE_REF_TZ 改成任意位置。
REF_LAT = float(os.environ.get('URNODE_REF_LAT', '38.9072'))
REF_LON = float(os.environ.get('URNODE_REF_LON', '-77.0369'))
REF_TZ = os.environ.get('URNODE_REF_TZ', 'America/New_York')
REFERENCE = {
    'label': '目标点', 'ip': '', 'fraudScore': None, 'isResidential': None,
    'asn': None, 'org': '', 'region': '', 'city': os.environ.get('URNODE_REF_NAME', 'Washington, D.C.'),
    'timezone': REF_TZ, 'lat': REF_LAT, 'lon': REF_LON,
    'note': '美东节点按与目标点的距离和时区筛选',
}
SKIPPED = []
DEFAULT_KOMARI_URL = os.environ.get('URNODE_KOMARI_URL', '')
# 可选：在控制台「服务器与系统设置」里登记你自己的其他服务器，仅做健康检查展示。
SERVERS = []

FRAUD_MAX = 15
EAST_FRAUD_MAX = 8      # 美东严格线：住宅 + 非广播 + fraudScore <= 8 + 与目标点同时区
EAST_MAX_KM = 350       # 美东近邻，必须同时符合时区和距离
MAX_PER_CITY = 2          # 同一小城市最多允许 2 个号共享，防止全压单点故障
MIN_CA = 2
REDRAW_MAX = 8
REST = (3, 3, 3, 900, 900, 900, 900, 3600)     # 一轮没抽到，隔几秒自己接着抽：先连着抽四轮，之后慢下来
BOOT_S = 25               # 刚建好的代理，过这么多秒还不通就算连不上
FIRST_DRAW_REASON = '新号自动建代理'
NO_PROXY = '该账号没有托管代理'
KEY_BAD = 'ur.io 不认这个 API Key 了'
PROBE_INTERVAL = 180      # 每 3 分钟巡检，第一时间发现漂移/掉线
DOWN_STREAK = 3
BAD_STREAK = 2
VAGUE_STREAK = 6          # 能连上，但一直查不出分：连着这么多次就换一条
IPCACHE_TTL = 6 * 3600
VERIFIED_SOURCES = ('ippure', 'ippure_manual')

# 按地区优先级发现单提供者城市，最终以出口的实测距离和时区为准。
EAST_TIERS = [
    ['Virginia', 'Maryland', 'District of Columbia'],                           # Tier 1: DMV 首都圈 (6~35km)
    ['Pennsylvania', 'Delaware', 'New Jersey', 'New York'],                     # Tier 2: 东北走廊 (180~350km)
    ['North Carolina', 'South Carolina', 'Ohio', 'Connecticut', 'Massachusetts', 'West Virginia'],  # Tier 3: 近邻 (360~750km)
    ['Maine', 'New Hampshire', 'Vermont', 'Rhode Island', 'Georgia', 'Michigan', 'Indiana', 'Kentucky', 'Florida'],  # Tier 4: 美东同区扩展
]
# 实测抽到的全是机房，或本来就是机房聚集地的美国城市。抽家宽时排到最后，在线超过 100 的直接跳过。
US_DATACENTER = {
    'Virginia': {'Ashburn', 'Dulles', 'Reston', 'Clarendon', 'Broadlands'},
    'New York': {'Manhattan', 'New York', 'Queens'}, 'New Jersey': {'Secaucus'},
    'California': {'Campbell', 'Mountain View', 'Los Gatos', 'Los Altos', 'Milpitas', 'Sunnyvale', 'Cupertino', 'Santa Clara',
                   'San Jose', 'Fremont', 'Alviso', 'Twentynine Palms', 'San Francisco'},
    'Washington': {'Seattle', 'Tukwila'}, 'Texas': {'Dallas', 'Richardson'}, 'Florida': {'Jacksonville', 'Tampa'},
}
COUNTRY_QUERY = {
    'HK': (['Hong Kong', 'Kowloon', 'Tsuen Wan', 'Tai Po'], 'hk'),
    'TW': (['Taiwan', 'Taipei', 'Taichung', 'Keelung'], 'tw'),
    'SG': (['Singapore', 'Changi'], 'sg'),
    'JP': (['Japan', 'Tokyo', 'Chiba', 'Osaka'], 'jp'),
    'TR': (['Turkey', 'Istanbul', 'Ankara'], 'tr'),
    'FR': (['France', 'Paris', 'Lyon', 'Marseille'], 'fr'),
    'AU': (['Australia', 'Sydney', 'Melbourne', 'Brisbane'], 'au'),
    'GB': (['United Kingdom', 'London', 'Manchester', 'Birmingham'], 'gb'),
    'NL': (['Netherlands', 'Amsterdam', 'Rotterdam'], 'nl'),
}
for _cc, _, _en in COUNTRIES:
    if _cc != 'us':
        COUNTRY_QUERY.setdefault('CAN' if _cc == 'ca' else _cc.upper(), ([_en], _cc))
VALID_TARGETS = {'auto', *SLOT_TARGET.values()}


def country_abbr_of(rec):
    code = rec.get('country_code') or rec.get('countryCode') or rec.get('country') or ''
    code = code.strip().lower()
    return next((SLOT_CC[k] for k, names in SLOT_COUNTRY_MATCH.items() if code in names), '')


lock = threading.RLock()
state = {
    'probe_running': False,
    'last_probe': None,
    'next_probe': None,
    'redrawing': set(),
    'progress': {},
    'jobs': {},      # 正在抽的账号 -> Event，置位就是叫停
    'cooldown': {},  # 账号 -> (连着几轮没抽到, 下一轮最早什么时候)
    'key_bad': set(),       # Key 失效了的账号
    'network': {},   # 账号 -> 它在 ur.io 那边是谁（只留摘要），用来认出接了几遍的同一个账号
    'keepers': set(),       # 接了几遍的，由谁去抽
    'round': {},     # 正在抽的这一次
    'rounds': {},    # 每个账号最近一次的结果
    'sites_running': False,
    'list_taken': 0,  # App 上一次自己来取节点名单的时间
    'komari': {'online': None, 'latency_ms': None, 'checked_at': None},
    'node_cert': {'domain': CERT_DOMAIN, 'expires_at': None, 'days_left': None, 'status': 'unknown'},
    'server_health': {},
}
proxies_mem = {}
redraw_due = threading.Event()
_account_locks = {}


def account_lock(account):
    # Reentrant so a redraw can probe its own candidate without blocking others.
    with lock:
        return _account_locks.setdefault(account, threading.RLock())


def now():
    return datetime.now(timezone.utc)


def iso(d):
    return d.strftime('%Y-%m-%dT%H:%M:%SZ') if d else None


def log(*a):
    print(datetime.now().strftime('%m-%d %H:%M:%S'), *a, flush=True)


def haversine_km(lat1, lon1, lat2, lon2):
    try:
        la1, lo1, la2, lo2 = map(math.radians, [float(lat1), float(lon1), float(lat2), float(lon2)])
        dlat, dlon = la2 - la1, lo2 - lo1
        a = math.sin(dlat / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin(dlon / 2) ** 2
        return int(round(6371 * 2 * math.asin(math.sqrt(min(1.0, a)))))
    except Exception:
        return None


def keys():
    path = f'{BASE}/keys.json'
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding='utf-8') as f:
            saved = json.load(f)
        if saved is None or isinstance(saved, dict):       # 坏掉的那几个当作没填，别的账号照常用
            return {a: k for a, k in (saved or {}).items()
                    if isinstance(k, str) and re.fullmatch(r'[!-~]+', k)}
    except (ValueError, RecursionError):
        pass
    raise AccountInputError('keys.json 已损坏。请先保留原文件，再从备份恢复')


def save_keys(kmap):
    tmp = f'{BASE}/keys.json.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(kmap, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, f'{BASE}/keys.json')


RELAY_PATH = f'{BASE}/relay.json'


def load_relays():
    if not os.path.exists(RELAY_PATH):
        return []
    try:
        with open(RELAY_PATH, encoding='utf-8') as f:
            return json.load(f) or []
    except Exception:
        return []


def save_relays(items):
    tmp = f'{RELAY_PATH}.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(items, f, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, RELAY_PATH)


def parse_relay_uri(uri):
    uri = (uri or '').strip()
    u = urllib.parse.urlparse(uri)
    scheme = (u.scheme or '').lower()
    name = urllib.parse.unquote(u.fragment or '').strip() or '美西中转'
    name = re.sub(r'["\r\n]', '', name)[:40].strip() or '美西中转'
    qs = urllib.parse.parse_qs(u.query)
    q1 = lambda k, d='': (qs.get(k) or [d])[0]
    if scheme == 'vless':
        if not u.username or not u.hostname:
            raise ValueError('VLESS 链接缺少 UUID 或服务器地址')
        port = u.port or 443
        sec = q1('security', 'none').lower()
        net = q1('type', 'tcp').lower()
        node = {
            'name': name, 'type': 'vless', 'server': u.hostname, 'port': port,
            'uuid': urllib.parse.unquote(u.username), 'udp': True,
            'tls': sec in ('tls', 'reality'), 'skip-cert-verify': q1('allowInsecure') in ('1', 'true'),
        }
        sni = q1('sni') or q1('host') or u.hostname
        if node['tls'] and sni:
            node['servername'] = sni
        fp = q1('fp')
        if fp:
            node['client-fingerprint'] = fp
        flow = q1('flow')
        if flow:
            node['flow'] = flow
        if net == 'ws':
            node['network'] = 'ws'
            wopts = {'path': urllib.parse.unquote(q1('path', '/'))}
            whost = q1('host') or sni
            if whost:
                wopts['headers'] = {'Host': whost}
            node['ws-opts'] = wopts
        elif net == 'grpc':
            node['network'] = 'grpc'
            node['grpc-opts'] = {'grpc-service-name': q1('serviceName', '')}
        return node
    if scheme == 'trojan':
        if not u.username or not u.hostname:
            raise ValueError('Trojan 链接缺少密码或服务器地址')
        node = {
            'name': name, 'type': 'trojan', 'server': u.hostname, 'port': u.port or 443,
            'password': urllib.parse.unquote(u.username), 'udp': True,
            'sni': q1('sni') or u.hostname, 'skip-cert-verify': q1('allowInsecure') in ('1', 'true'),
        }
        if q1('type', '').lower() == 'ws':
            node['network'] = 'ws'
            node['ws-opts'] = {'path': urllib.parse.unquote(q1('path', '/')), 'headers': {'Host': q1('host') or node['sni']}}
        return node
    if scheme in ('socks', 'socks5'):
        if not u.hostname or not u.port:
            raise ValueError('SOCKS 链接缺少地址或端口')
        node = {'name': name, 'type': 'socks5', 'server': u.hostname, 'port': u.port, 'udp': True}
        if u.username:
            node['username'] = urllib.parse.unquote(u.username)
        if u.password:
            node['password'] = urllib.parse.unquote(u.password)
        return node
    raise ValueError('目前支持 vless://、trojan://、socks5:// 分享链接')


# ---------------- DB ----------------
@contextmanager
def db():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()


def init_db():
    with db() as c:
        c.executescript('''
        create table if not exists probes(id integer primary key, t text, account text, ip text, fraud integer,
            residential integer, broadcast integer, country text, region text, city text, asn integer, org text,
            latency integer, ok integer, qualified integer, error text, location_name text);
        create index if not exists probes_acct on probes(account, id);
        create table if not exists ipcache(ip text primary key, t real, data text);
        create table if not exists verified_ips(
            ip text primary key, fraud integer not null, residential integer not null,
            broadcast integer not null, note text, verified_at text not null);
        create table if not exists redraw_log(id integer primary key, t text, account text, frm text, too text,
            result text, note text);
        create table if not exists settings(k text primary key, v text);
        create table if not exists friends(
            id integer primary key autoincrement, username text unique not null collate nocase,
            display_name text, pass_hash text not null, sub_token text unique not null,
            allowed_accounts text not null, selected_accounts text not null,
            block_udp integer not null default 1, enabled integer not null default 1,
            created_at text, updated_at text);
        create table if not exists sessions(
            digest text primary key, friend_id integer, expires integer not null);
        create index if not exists sessions_owner on sessions(friend_id);
        create index if not exists sessions_expire on sessions(expires);
        create table if not exists badloc(location_id text primary key, t real, name text);
        create table if not exists homes(account text primary key, provider text not null, loc text not null, client_id text);
        create table if not exists sites(account text primary key, client_id text, t real, data text);
        create table if not exists badhome(provider text, kind text, until real not null, primary key(provider, kind));
        ''')
        cols = {r['name'] for r in c.execute('pragma table_info(probes)')}
        # Never infer the source of a legacy fraud score.
        for col, typ in [('t', 'text'), ('ip', 'text'), ('fraud','integer'), ('residential','integer'),
                         ('broadcast','integer'), ('country','text'), ('region','text'), ('city','text'),
                         ('asn','integer'), ('org','text'), ('latency','integer'), ('ok','integer'),
                         ('qualified','integer'), ('error','text'), ('location_name','text'),
                         ('cold_ms','integer'), ('warm_ms','integer'),
                         ('timezone', 'text'), ('distance_km', 'integer'), ('east_ready', 'integer'),
                         ('client_id', 'text'), ('score_source', "text not null default 'unknown'"),
                         ('cf_challenge', 'integer not null default 0'), ('country_code', 'text'),
                         ('proxycheck_risk', 'integer'), ('added_ms', 'integer'), ('second', 'text')]:
            if col not in cols:
                c.execute(f'alter table probes add column {col} {typ}')
        # 只有低延迟的记录才有 added_ms，碰巧是住宅的也不算抽到过家宽
        old = [r['account'] for r in c.execute("select distinct account from probes where qualified=1 and residential=1 and added_ms is null and score_source like 'ippure%'")]
    if setting('home_seen') is None:        # 1.3 和更早没单独记过，从检测历史里补上
        set_setting('home_seen', sorted(a for a in old if account_kind(a) == 'home'))


def setting(k, default=None):
    with db() as c:
        r = c.execute('select v from settings where k=?', (k,)).fetchone()
    return json.loads(r['v']) if r else default


def set_setting(k, v):
    save_settings({k: v})


def save_settings(values):
    """几项一起存：要么都存上，要么都没动。"""
    with db() as c:
        c.executemany('insert or replace into settings values(?,?)', [(k, json.dumps(v)) for k, v in values.items()])


def all_accounts():
    overrides = setting('account_slots', {})
    res = []
    for a in DEFAULT_ACCOUNTS:
        item = dict(a)
        if item['account'] not in LOCKED and item['account'] in overrides:
            item['slot'] = overrides[item['account']]
        res.append(item)
    known = {a['account'] for a in res}
    for extra in setting('extra_accounts', []):
        if extra.get('account') and extra['account'] not in known:
            acct = extra['account']
            slot = overrides.get(acct, extra.get('slot', 'east'))
            res.append({'account': acct, 'email': extra.get('email', ''), 'slot': slot})
            known.add(acct)
    return res


@contextmanager
def idle_account(account):
    guard = account_lock(account)
    if not guard.acquire(blocking=False):
        raise ValueError('这个账号正忙，稍等一下再试')
    try:
        if account in state['redrawing']:
            raise ValueError('这个账号正在抽，稍等一下再试')
        yield
    finally:
        guard.release()


def require_account(account):
    """写入前在全局锁内再看一次，请求刚进来时读到的账号可能已被另一页移除。"""
    if not any(a['account'] == account for a in all_accounts()):
        raise ValueError('这个账号已移除，请刷新页面')


def set_account_slot(account, slot):
    with idle_account(account), lock:
        require_account(account)
        if protected(account):
            raise ValueError('这个节点停了重抽，先恢复再改地区')
        save_slot(account, slot)


def save_slot(account, slot):
    if not isinstance(slot, str) or slot not in SLOT_LABEL or slot == 'hawaii_locked':
        raise ValueError('没有这个地区')
    with lock:
        ov = setting('account_slots', {})
        ov[account] = slot
        set_setting('account_slots', ov)


def account_slot(account):
    for a in all_accounts():
        if a['account'] == account:
            return a.get('slot', 'general')
    return 'general'


def account_kind(account):
    return 'fast' if setting('account_kinds', {}).get(account) == 'fast' else 'home'


def set_account_kind(account, kind):
    if kind not in KINDS:
        raise ValueError('未知节点类型')
    with lock:
        new = {'account_kinds': {**setting('account_kinds', {}), account: kind}}
        if kind == 'fast':
            new['home_seen'] = home_rule_without(account)
        save_settings(new)


# 登记名 -> 大家认得的名字，认不出的留空。登记名里混着街道地址和个人姓名，所以分享、晒图、公开数据只写这里有的
BRANDS = {'centurylink|qwest': 'CenturyLink', 'cablevision|altice': 'Optimum', 'windstream': 'Windstream', 'mediacom': 'Mediacom', 'cable one|sparklight': 'Cable One',
          'telefonica de argentina': 'Movistar', 'telefonica germany': 'O2', 'telekom deutschland|deutsche telekom': 'Telekom', 'odido': 'Odido', r'\bsfr\b': 'SFR', r'\borange\b': 'Orange',
          r'\bee limited': 'EE', r'\bnos\b': 'NOS', r'\beolo\b': 'EOLO', 'elisa oyj': 'Elisa', 'telenor': 'Telenor', '(tet|ltc)-hom': 'Tet', 'cablenet': 'Cablenet', 'giganet': 'Giganet',
          'rcs & rds|digi (romania|spain)': 'Digi', 'teen telecom': 'Teen Telecom', 'telekom srbija': 'Telekom Srbija', 'makedonski telekom': 'Makedonski Telekom', 'kyivstar': 'Kyivstar', 'farl': 'Farlep', 'bashinformsvyaz': 'Bashinformsvyaz',
          'superonline': 'Superonline', 'mgts': 'MGTS', 'luckynet': 'LuckyNet', 'numericable': 'SFR', 'versatel': '1&1', r'\bkpn\b': 'KPN', r'\bclaro\b': 'Claro', 't-mobile': 'T-Mobile', 'turknet': 'TurkNet', 'turk telekom': 'Türk Telekom', 'saudi telecom|^stc,': 'STC', 'algerie telecom|adsl batna': 'Algérie Télécom',
          'gesti.n de direccionamiento': 'Telmex', 'telstra': 'Telstra', 'aussie broadband': 'Aussie Broadband', 'wide open west': 'WOW!', 'csl next g': 'csl', r'b\.net hrvatska': 'B.net', 'tpg': 'TPG', 'iinet': 'iiNet', 'open computer network': 'OCN', 'viettel': 'Viettel', 'vnpt|vietnam posts': 'VNPT',
          'fpt telecom': 'FPT', 'saigon postel': 'SPT', 'globe telecom|gbb-': 'Globe', 'tmnet|telekom malaysia': 'Unifi', 'suvidha cable': 'Suvidha', 'vee time': '威达云端', '^play$': 'Play'}


def brand(org):
    org = (org or '').lower()
    return (next((name for name, (_, _, keys) in ISPS.items() if any(re.search(r'\b' + re.escape(k), org) for k in keys)), '')
            or next((name for key, name in BRANDS.items() if re.search(key, org)), ''))


def isp_terms(text):
    return [t.strip() for t in re.split(r'[,，、|\n]', text or '') if t.strip()]


def isp_ok(text, rec):
    """没有指定运营商，或出口的 AS 号、登记名称对得上其中一个。"""
    org, asn = (rec.get('org') or '').lower(), rec.get('asn')
    for t in (terms := isp_terms(text)):
        known = next((v for k, v in ISPS.items() if k.lower() == t.lower()), None)
        num = re.fullmatch(r'(?:as)?(\d{1,10})', t, re.I)
        if known and (asn in known[1] or any(w in org for w in known[2])):
            return True
        if num and asn == int(num[1]) or not known and not num and t.lower() in org:
            return True
    return not terms


def account_isp(account):
    return setting('account_isps', {}).get(account, '')


def clean_isp(text):
    terms = isp_terms(text) if isinstance(text, str) else None
    if terms is None or len(text) > 120 or len(terms) > 6 or any(len(t) < 2 or not t.isprintable() for t in terms):
        raise AccountInputError('运营商最多填 6 个，用逗号隔开，每个至少 2 个字')
    return '，'.join(terms)


def set_account_isp(account, text):
    text = clean_isp(text)
    with lock:
        isps = setting('account_isps', {})
        isps.pop(account, None)
        if text:
            isps[account] = text
        set_setting('account_isps', isps)


def pinned_set():
    return set(setting('pinned_accounts', []))


def protected(account):
    return account in LOCKED or account in pinned_set()


def set_pinned(account, val):
    """停止重抽：正在抽的也停下。恢复之后，坏了的马上接着抽。"""
    if val:
        return stop_redraw(account)
    with lock:
        require_account(account)
        if account in LOCKED:
            raise ValueError('该节点已永久锁定')
        set_setting('pinned_accounts', sorted(pinned_set() - {account}))
        state['cooldown'].pop(account, None)
    redraw_due.set()


def add_redraw_log(account, frm, too, result, note):
    with db() as c:
        c.execute('insert into redraw_log(t,account,frm,too,result,note) values(?,?,?,?,?,?)',
                  (iso(now()), account, frm, too, result, note))
    log('REDRAW', account, frm, '->', too, result, note)       # note 里不写 IP，日志常会贴出来求助
    if account in state['round']:
        note_draw(account, result, note)


# ---------------- 一轮的结果 ----------------
# 自愿分享：默认不发，用户在控制台点了「愿意」才发。发到公开的 ntfy 主题，谁都看得到发了什么，官网定时汇总。
# 填 0 或留空就是彻底去掉这个功能。
SHARE_URL = os.environ.get('URNODE_SHARE_URL', 'https://ntfy.sh/urnode-results')
if SHARE_URL == '0':
    SHARE_URL = ''


def draw_why(slot, kind, result, note, r):
    """这一抽碰到了什么。"""
    if result != '不合格':
        return {'合格': 'ok', '待复核': 'review'}.get(result)
    if not r.get('ok'):
        return 'dead'
    if 'IP 就变了' in note:
        return 'jump'
    if not in_slot_region(slot, r):
        return 'region'
    if kind == 'fast':
        return 'slow'
    if r.get('broadcast'):
        return 'broadcast'
    if r.get('residential') == 0:
        return 'hosting'
    if needs_review(r, slot):
        return 'review'
    return 'listed' if second_of(r)['bad'] else 'risk'


def note_draw(account, result, note):
    """只记结果，不记 IP、城市和账号。"""
    box = state['round'][account]
    r = (recent(account, 1) or [{}])[0]
    why = draw_why(box['slot'], box['kind'], result, note, r)
    if not why or note.startswith('已检测到'):
        return
    d = {'why': why, 'at': round(time.time() - box['t'])}
    if r.get('ok') and r.get('fraud') is not None:
        d['risk'] = round(r['fraud'])
    if why == 'ok':
        d.update(ms=r.get('warm_ms'), isp=brand(r.get('org')))
    box['draws'].append(d)


def finish_round(account, ok):
    box = state['round'].pop(account)
    if not box['draws']:
        return
    report = dict(v=VERSION, slot=box['slot'], kind=box['kind'], only_isp=box['isp'], ok=ok,
                  sec=round(time.time() - box['t']), draws=box['draws'])
    state['rounds'][account] = report
    share = False
    if box['slot'] in SLOT_TARGET:
        set_setting('last_round', report)       # 开之前先给用户看会发什么
        share = bool(SHARE_URL) and setting('share_stats') is True
    if ok or share:
        threading.Thread(target=after_round, args=(account, report, share), daemon=True).start()


def after_round(account, report, share):
    """抽到了就顺手测一遍能开哪些网站。用户同意分享的话，测完再一起发。"""
    got = check_sites(account) if report['ok'] else None
    if got and report['slot'] in SLOT_TARGET:
        original = report
        report = dict(report, sites={x['name']: x['ok'] for x in got['sites'] if x['ok'] is not None}, mbps=got['mbps'])
        # 测网速期间可能又抽完了一轮，或刚恢复了备份。只补上本轮的结果。
        with db() as c:
            c.execute("update settings set v=? where k='last_round' and v=?", (json.dumps(report), json.dumps(original)))
    if share and setting('share_stats') is True:      # 测网站要一会儿，这中间可能点了「不发了」
        share_round(report)


def share_round(report):
    """发不出去就算了，不重试，不影响使用。"""
    try:
        notify_http(SHARE_URL, report)
    except NotifyError:
        return
    set_setting('share_last', {'t': iso(now()), 'report': report})


# ---------------- Infra checks ----------------
def _cert_info(domain, cert_paths):
    exp_dt = None
    for cert_path in cert_paths:
        try:
            if os.path.exists(cert_path):
                r = subprocess.run(['openssl', 'x509', '-enddate', '-noout', '-in', cert_path],
                                   capture_output=True, text=True, timeout=5)
                m = re.search(r'notAfter=(.+)', r.stdout)
                if m:
                    exp_dt = datetime.strptime(m.group(1).strip(), '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                    break
        except Exception:
            pass
    if exp_dt is None:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((domain, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    na = ssock.getpeercert().get('notAfter')
                    if na:
                        exp_dt = datetime.strptime(na, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
        except ssl.SSLCertVerificationError as e:
            if getattr(e, 'verify_code', None) == 10:  # 链中有证书过期，握手失败，拿不到具体日期
                return {'domain': domain, 'expires_at': None, 'days_left': None, 'status': 'danger'}
        except Exception:
            pass
    if exp_dt:
        days = int((exp_dt - now()).total_seconds() // 86400)
        st = 'danger' if days <= 3 else ('warn' if days <= 14 else 'ok')
        return {'domain': domain, 'expires_at': iso(exp_dt), 'days_left': days, 'status': st}
    return {'domain': domain, 'expires_at': None, 'days_left': None, 'status': 'unknown'}


def check_node_cert():
    if CERT_DOMAIN and CERT_DOMAIN not in ('localhost', '127.0.0.1', '::1'):
        state['node_cert'] = _cert_info(CERT_DOMAIN, (f'/etc/letsencrypt/live/{CERT_DOMAIN}/fullchain.pem',))


def in_container():
    if os.environ.get('ALTARE_URL') or os.environ.get('KUBERNETES_SERVICE_HOST') \
            or os.path.exists('/.dockerenv') or os.path.exists('/run/.containerenv'):
        return True
    try:
        with open('/proc/mounts') as f:
            return any(p[1:3] == ['/', 'overlay'] for p in map(str.split, f))
    except OSError:
        return False


def host_telemetry():
    info = {}
    if in_container():  # 容器里读到的是整台宿主机的数据
        return info
    try:
        if hasattr(os, 'statvfs') and os.path.exists('/'):
            st = os.statvfs('/')
            total_b = st.f_blocks * st.f_frsize
            avail_b = st.f_bavail * st.f_frsize
            used_b = total_b - (st.f_bfree * st.f_frsize)
            info['disk_total_gb'] = round(total_b / (1024 ** 3), 1)
            info['disk_free_gb'] = round(avail_b / (1024 ** 3), 1)
            info['disk_pct'] = round(100 * used_b / max(1, total_b))
        if os.path.exists('/proc/meminfo'):
            mem = {}
            with open('/proc/meminfo') as f:
                for line in f:
                    k, _, v = line.partition(':')
                    nums = v.strip().split()
                    if nums and nums[0].isdigit():
                        mem[k] = int(nums[0])
            tot = mem.get('MemTotal', 0)
            avail = mem.get('MemAvailable', mem.get('MemFree', 0))
            if tot > 0:
                info['mem_total_gb'] = round(tot / (1024 ** 2), 2)
                info['mem_used_gb'] = round((tot - avail) / (1024 ** 2), 2)
                info['mem_pct'] = round(100 * (tot - avail) / tot)
        if os.path.exists('/proc/loadavg'):
            with open('/proc/loadavg') as f:
                info['load_1m'] = float(f.read().split()[0])
        if os.path.exists('/proc/uptime'):
            with open('/proc/uptime') as f:
                sec = float(f.read().split()[0])
                info['uptime_days'] = round(sec / 86400, 1)
    except Exception:
        pass
    return info


def get_servers():
    raw = setting('servers')
    if not isinstance(raw, list) or not raw:
        return [dict(s) for s in SERVERS]
    out = []
    for s in raw[:50]:
        if isinstance(s, dict) and s.get('id') and s.get('name'):
            out.append(dict(s))
    return out or [dict(s) for s in SERVERS]


def normalize_server(body, existing=None):
    if not isinstance(body, dict):
        raise ValueError('参数格式错误')
    name = (body.get('name') or (existing or {}).get('name') or '').strip()[:60]
    if not name:
        raise ValueError('请填写服务器名称')
    def clean_str(key, limit=160):
        v = body.get(key, (existing or {}).get(key, ''))
        return str(v or '').strip()[:limit]
    def clean_url(key):
        v = clean_str(key, 300)
        if v and not v.startswith(('http://', 'https://')):
            raise ValueError(f'{key} 必须以 http:// 或 https:// 开头')
        return v
    sid = clean_str('id', 40) or ('srv-' + pysecrets.token_hex(4))
    if not re.fullmatch(r'[A-Za-z0-9._-]+', sid):
        sid = 'srv-' + pysecrets.token_hex(4)
    return {
        'id': sid,
        'name': name,
        'region': clean_str('region', 40),
        'role': clean_str('role', 120),
        'spec': clean_str('spec', 80),
        'usage': clean_str('usage', 30) or '备用',
        'free_tag': clean_str('free_tag', 60),
        'console_url': clean_url('console_url'),
        'extra_url': clean_url('extra_url'),
        'health_url': clean_url('health_url'),
        'ssh': clean_str('ssh', 160),
        'warn': clean_str('warn', 240),
    }


def _open_http(req, timeout, redirect=True):
    # HTTPError 自己也带着响应。进入 with 之前就抛出来，调用处的 with 关不到它。
    send = urllib.request.urlopen if redirect else urllib.request.build_opener(_NoRedirect).open
    try:
        return send(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        e.close()
        raise


def _http_health(url, timeout):
    """有 HTTP 答复就记延迟。需要登录等 4xx 也说明服务在线。"""
    start = time.time()
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'urnode/1'})
        with _open_http(req, timeout) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        return {'online': False, 'latency_ms': None, 'checked_at': iso(now())}
    return {'online': 200 <= code < 500, 'latency_ms': int((time.time() - start) * 1000), 'checked_at': iso(now())}


def check_servers_health():
    res = {}
    for s in get_servers():
        url = (s.get('health_url') or '').strip()
        if url.startswith(('http://', 'https://')):
            res[s['id']] = _http_health(url, 6)
    with lock:
        state['server_health'] = res


def check_komari():
    url = (setting('komari_url', DEFAULT_KOMARI_URL) or DEFAULT_KOMARI_URL).strip()
    if url:
        state['komari'] = _http_health(url, 10)


# ---------------- URnetwork API ----------------
def api(account, method, path, body=None, timeout=25, bearer=None):
    hdr = {'Content-Type': 'application/json', 'User-Agent': 'urnode/1'}
    tok = bearer if bearer is not None else (keys().get(account) if account else None)
    req = urllib.request.Request(API + path, method=method, headers=hdr,
                                 data=json.dumps(body).encode() if body is not None else None)
    if tok:
        req.add_unredirected_header('Authorization', 'Bearer ' + tok)
    try:
        with _open_http(req, timeout=timeout) as r:
            data = json.loads(r.read() or b'null')
            if tok and tok in json.dumps(data, ensure_ascii=False):
                raise RuntimeError('上游响应包含请求凭据')
            state['key_bad'].discard(account)
            return data
    except urllib.error.HTTPError as e:
        if account and tok and e.code == 401:
            state['key_bad'].add(account)
        # Provider error bodies may echo proxy URLs or authorization headers.
        raise RuntimeError(f'HTTP {e.code} {path}') from None
    except (HTTPException, ValueError, RecursionError):
        raise RuntimeError('没收到 ur.io 的完整答复') from None


def parked():
    """同一个 ur.io 账号接了几遍的：让位的名字 -> 去抽的那个名字。
    免费账号同时只能开一条，每个名字都去抽，就会没完没了地互相删。"""
    names = [a['account'] for a in all_accounts()]
    if len(names) < 2:
        return {}
    with lock, db() as c:
        net, busy, kept = dict(state['network']), set(state['redrawing']), set(state['keepers'])
        live = {a: proxies_mem[a]['client_id'] for a in names if a in proxies_mem}
        drew = {r['account']: r['client_id'] for r in c.execute('select account, client_id from homes')}
    held, groups = pinned_set() | LOCKED, []
    for a in names:
        marks, group = {net.get(a), live.get(a)} - {None}, [a]
        for g in [g for g in groups if g[0] & marks]:
            groups.remove(g)
            marks, group = marks | g[0], g[1] + group
        groups.append((marks, group))
    out = {}
    for _, group in groups:
        now_ids = {live[a] for a in group if a in live}
        mine = {a for a in group if drew.get(a) in now_ids}
        # 现在这条是谁抽的就归谁。刚建好还没记下的，归一直在抽的。来路不明的先给锁着的，没有节点就先给还在用的
        first = min(group, key=lambda a: (a not in mine, a not in kept, (a in held) != bool(now_ids), a not in busy, names.index(a)))
        out.update({a: first for a in group if a != first})
    return out


def stand_aside(account):
    other = parked().get(account)
    if other:
        raise AccountInputError(f'和「{other}」是同一个 ur.io 账号，同时只能开一条。想换地区，去「{other}」上换')


def network_mark(client):
    net = client.get('network_id')
    return key_mark(net) if isinstance(net, str) and net.strip('0-') else None


def refresh_proxy(account):
    d = api(account, 'GET', '/network/proxies')
    if not isinstance(d, dict) or d.get('error') or not isinstance(d.get('clients'), list):
        raise RuntimeError('代理列表响应异常')
    clients = [c for c in d['clients'] if c.get('proxy_client')]
    if not clients:
        with lock:
            proxies_mem.pop(account, None)
        return None
    clients.sort(key=lambda c: c.get('create_time') or '')
    c = clients[-1]
    pc = c['proxy_client']
    url = pc.get('https_proxy_url')
    u = urllib.parse.urlparse(url)
    if u.scheme != 'https' or not u.hostname or not c.get('client_id'):
        raise RuntimeError('无有效的 HTTPS 托管代理')
    port = u.port or pc.get('https_proxy_port') or 443
    if not str(port).isascii() or not str(port).isdigit() or not 1 <= int(port) <= 65535:
        raise RuntimeError('无效的托管代理端口')
    token = pc.get('auth_token')
    host = pc.get('proxy_host')
    if not isinstance(token, str) or not re.fullmatch(r'[A-Za-z0-9._~+/=-]+', token):
        token = None
    if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9._-]+', host):
        host = None
    if host and (not token or token.lower() in host.lower()):
        host = None
    location_name = re.sub(r'^HTTPS proxy · ', '', c.get('description') or '')
    if ('://' in location_name or u.hostname in location_name.lower()
            or (token and token.lower() in location_name.lower())):
        location_name = ''
    info = {
        'client_id': c['client_id'], 'url': url, 'server': u.hostname,
        'port': int(port), 'host': host, 'auth_token': token,
        'location_name': location_name,
        'all_client_ids': [x['client_id'] for x in clients],
    }
    with lock:
        proxies_mem[account] = info
        if network_mark(c):
            state['network'][account] = network_mark(c)
        idle = parked()
        state['keepers'] = state['keepers'] - set(idle) | set(idle.values())
        for a in idle:       # 让位的不算有节点，同一条不会在订阅里出现两份
            proxies_mem.pop(a, None)
    return None if account in idle else info


class AccountInputError(ValueError):
    """Only these locally authored messages are safe to return to the caller."""


class InvalidKey(AccountInputError):
    """同一个 Key 再试也没用，直接让用户改。"""


def add_or_update_account(account, auth_code=None, api_key=None, email='', slot='east', kind='home', isp='', rekey=False):
    """接入一个号。rekey：只换 Key，地区和类型照旧，停着的也还停着。"""
    account = (account or '').strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{2,40}', account) or account.lower().startswith('urn_'):
        raise AccountInputError('账号名请用 2–40 位字母、数字、点、下划线或短横线，不要填写密钥')
    if (not isinstance(email, str) or 'urn_' in email.lower()
            or any(s and s in (account, email) for s in (api_key, auth_code) if isinstance(s, str))):
        raise AccountInputError('请勿在账号名或邮箱中填写凭据')
    with take_over(account):
        if account in LOCKED:
            raise AccountInputError('这个节点永久保留，不能换')
        if rekey and account not in {a['account'] for a in all_accounts()}:
            raise AccountInputError('这个账号已经移除了，要用就重新接入')
        has_proxy = _save_account(account, auth_code, api_key, email, slot, kind, isp, keep_pin=rekey)
        with lock:
            state['setup_error'] = None
            stopped = protected(account)
            if not has_proxy and not stopped:
                if account not in state['redrawing']:
                    schedule_redraw(account, FIRST_DRAW_REASON, 'auto')
                return f'{account} 接上了，开始抽'
    threading.Thread(target=adopt, args=(account,), daemon=True).start()
    return f'{account} 换上了，还是停着，要抽就点「接着抽」' if stopped else f'{account} 接上了，先看看原来那条能不能用'


def adopt(account):
    """账号里本来就有一条代理：合格就直接用。不合格的连查两遍，剩下的交给自动换，停了的、关了自动换的都不去动。"""
    for _ in range(BAD_STREAK):
        rec = probe_account(account, wait=True)
        if not rec or rec['qualified']:
            return
        time.sleep(5)
    redraw_due.set()


def _save_account(account, auth_code, api_key, email, slot, kind='home', isp='', keep_pin=False):
    """返回账号里有没有代理。以前下载的 pick.py 会直接调它，不传类型和运营商，默认值不能去掉。"""
    if not keep_pin:
        if kind not in KINDS:
            raise AccountInputError('未知节点类型')
        isp = clean_isp(isp)
        if not isinstance(slot, str) or slot not in SLOT_LABEL or slot == 'hawaii_locked':
            raise AccountInputError('未知目标地区')
    if (bool(auth_code) == bool(api_key) or not isinstance(auth_code or api_key, str)
            or not (auth_code or api_key).strip()):
        raise AccountInputError('请提供一项有效的 Auth Code 或 API Key')
    if api_key:
        final_key = api_key.strip()
        if not re.fullmatch(r'urn_[!-~]+', final_key):
            raise InvalidKey('请粘贴完整的 API Key，以 urn_ 开头，中间不能有空格或换行')
    else:
        r1 = api(None, 'POST', '/auth/code-login', {'auth_code': auth_code.strip()})
        jwt = r1.get('by_jwt') if isinstance(r1, dict) and not r1.get('error') else None
        if not isinstance(jwt, str) or not re.fullmatch(r'[!-~]+', jwt):
            raise AccountInputError('授权码换取登录凭据失败，请检查是否过期')
        r2 = api(None, 'POST', '/account/api-key', {'name': f'urnode-{account}'}, bearer=jwt)
        final_key = r2.get('api_key') if isinstance(r2, dict) and not r2.get('error') else None
        if not isinstance(final_key, str) or not re.fullmatch(r'urn_[!-~]+', final_key):
            raise AccountInputError('创建长期 API Key 失败')
    try:
        d = api(None, 'GET', '/network/proxies', bearer=final_key)
    except RuntimeError as e:
        if str(e).startswith('HTTP 401 '):
            raise InvalidKey('API Key 无效或已删除，请到 ur.io 重新创建') from None
        if str(e).startswith('HTTP 403 '):
            raise AccountInputError('ur.io 拒绝了这次请求，请检查账号权限和网络后再试') from None
        raise
    if (not isinstance(d, dict) or d.get('error') or not isinstance(d.get('clients'), list)
            or any(not isinstance(c, dict) for c in d['clients'])):
        raise AccountInputError('无法确认该账号的代理列表')
    clients = [c for c in d['clients'] if c.get('proxy_client')]
    has_proxy, net = bool(clients), next(filter(None, map(network_mark, clients)), None)
    with lock, files_together(f'{BASE}/keys.json'):      # 没存成就全是原来的样子，不会报了失败却换掉了一半
        saved, nets = keys(), state['network']
        # 本来就重复的，换一把同账号的新 Key 不拦，不然一把也换不上
        again = next((a['account'] for a in all_accounts() if a['account'] != account
                      and (final_key == saved.get(a['account']) != saved.get(account)
                           or net and net == nets.get(a['account']) != nets.get(account))), None)
        if again:
            again = parked().get(again, again)
            raise AccountInputError(f'这个 ur.io 账号已经接过了，就是「{again}」。同时只能开一条：想换地区，去「{again}」上换；想多开几条，要再注册一个 ur.io 账号')
        save_keys({**saved, account: final_key})
        if not keep_pin:  # 只换 Key 时不写设置，验证期间改过的地区、类型和停抽状态都保留
            isps = {**setting('account_isps', {}), account: isp}
            new = {'account_kinds': {**setting('account_kinds', {}), account: kind},
                   'pinned_accounts': sorted(pinned_set() - {account}),
                   'account_isps': {a: text for a, text in isps.items() if text}}
            if kind == 'fast':
                new['home_seen'] = home_rule_without(account)
            if account not in {a['account'] for a in DEFAULT_ACCOUNTS}:
                new['account_slots'] = {**setting('account_slots', {}), account: slot}
                ex = setting('extra_accounts', [])
                if not any(x.get('account') == account for x in ex):
                    new['extra_accounts'] = [*ex, {'account': account, 'email': email.strip(), 'slot': slot}]
            save_settings(new)
        proxies_mem.pop(account, None)
        nets.pop(account, None)
        if net:
            nets[account] = net
        state['key_bad'].discard(account)
        state['cooldown'].pop(account, None)        # 旧 Key 失败以后歇的那一阵，新 Key 不用等
    return has_proxy


def remove_account(account):
    """从控制台移除：停下，忘掉它的 Key 和记录。ur.io 那边的账号和代理都不动，以后还能接回来。
    朋友的名单里也去掉，以后同名的新账号不会跟着给出去。"""
    if account in LOCKED or account in {a['account'] for a in DEFAULT_ACCOUNTS}:
        raise AccountInputError('这个节点永久保留，不能移除')
    def without(old):
        return ({a: v for a, v in old.items() if a != account} if isinstance(old, dict)
                else [x for x in old if (x['account'] if isinstance(x, dict) else x) != account])

    with take_over(account), lock, files_together(f'{BASE}/keys.json'):
        halt(account)
        left = {k: without(old) for k in ('extra_accounts', 'account_slots', 'account_kinds', 'account_isps', 'pinned_accounts', 'rejected', 'notify_state', 'friend_accounts')
                if (old := setting(k)) is not None}
        if setting('friend_account') == account:
            left['friend_account'] = None
        left['home_seen'] = [a for a in home_rule_without(account) if a != account]
        save_keys(without(keys()))
        with db() as c:
            c.executemany('insert or replace into settings values(?,?)', [(k, json.dumps(v)) for k, v in left.items()])
            for r in c.execute('select id, allowed_accounts, selected_accounts from friends').fetchall():
                allowed, selected = json.loads(r['allowed_accounts']), json.loads(r['selected_accounts'])
                # 空名单等于不限。只给看这一条的，留一个对不上任何账号的空名字，保持什么都看不到
                c.execute('update friends set allowed_accounts=?, selected_accounts=? where id=?',
                          (json.dumps(without(allowed) or allowed and ['']), json.dumps(without(selected)), r['id']))
            for t in ('homes', 'probes', 'sites'):
                c.execute(f'delete from {t} where account=?', (account,))
        proxies_mem.pop(account, None)
        state['key_bad'].discard(account)
        state['keepers'].discard(account)
        for k in ('cooldown', 'round', 'rounds', 'network'):
            state[k].pop(account, None)


# ---------------- probe ----------------
def curl(url_proxy, target, timeout=25):
    """Collect endpoint status separately from curl transport errors. Do not put proxy secrets in argv."""
    t0 = time.monotonic()
    fmt = r'\n%{http_code}\t%header{cf-mitigated}'
    try:
        r = subprocess.run(
            ['curl', '-q', '-sS', '-m', str(timeout), '--config', '-', '--noproxy', '',
             '-H', 'Accept: application/json', '-w', fmt, target],
            input='proxy = ' + json.dumps(url_proxy) + '\n',
            capture_output=True, text=True, errors='replace', timeout=timeout + 2,
        )
    except (subprocess.TimeoutExpired, OSError):
        return 1, '', None, '探针超时或无法启动', 0, False
    ms = int((time.monotonic() - t0) * 1000)
    body, _, footer = r.stdout.rpartition('\n')
    status, _, cf = footer.partition('\t')
    status = int(status) if status.isdigit() else 0
    err = f'curl 错误 {r.returncode}' if r.returncode else f'HTTP {status}'
    return r.returncode, body, ms, err, status, cf.strip().lower() == 'challenge'


def latency_bench(proxy_url, timeout=12):
    """Two transfers, one curl connection pool. Missing/reconnected warm samples stay NULL."""
    url = 'https://www.gstatic.com/generate_204'
    try:
        result = subprocess.run(
            ['curl', '-q', '-sS', '--config', '-', '--noproxy', '', '--max-time', str(timeout),
             '-w', r'%{http_code} %{num_connects} %{time_starttransfer}\n',
             '-o', os.devnull, url, '-o', os.devnull, url],
            input='proxy = ' + json.dumps(proxy_url) + '\n',
            capture_output=True, text=True, timeout=timeout * 2 + 2)
    except (OSError, subprocess.TimeoutExpired, UnicodeError):
        return None, None

    def sample(line, reused):
        try:
            status, connections, seconds = line.split()
            count, elapsed = int(connections), float(seconds)
            if status != '204' or (count != 0 if reused else count < 1):
                return None
            if math.isfinite(elapsed) and 0 < elapsed <= timeout:
                return max(1, round(elapsed * 1000))
        except (ValueError, OverflowError):
            pass
        return None

    rows = result.stdout.splitlines()
    cold = sample(rows[0], False) if rows else None
    warm = sample(rows[1], True) if cold and len(rows) == 2 and not result.returncode else None
    return cold, warm


def valid_score(value):
    return type(value) in (int, float) and 0 <= value <= 100


def purity_lookup(proxy_url, timeout=25):
    errors, challenged = [], False
    for host in ('my.ippure.com', 'api.ippure.com'):
        rc, out, ms, err, status, challenge = curl(proxy_url, f'https://{host}/v1/info', timeout)
        challenged |= challenge
        if not rc and status == 200 and not challenge:
            try:
                j = json.loads(out)
                if isinstance(j, dict) and valid_score(j.get('fraudScore')):
                    j['ip'] = str(ipaddress.ip_address(j['ip']))
                    j['_source'] = 'ippure'
                    return j, ms, None, challenged
            except (ValueError, KeyError, TypeError):
                pass
            err = '响应缺少有效 IP 或分数'
        errors.append(f'{host} {"CF 挑战" if challenge else err}')
    return None, None, '；'.join(errors), challenged


def ip_only(proxy_url, timeout=20):
    rc, out, ms, _, status, _ = curl(proxy_url, 'https://api.bringyour.com/my-ip-info', timeout)
    if not rc and status == 200:
        try:
            return str(ipaddress.ip_address(json.loads(out)['info']['ip'])), ms
        except (ValueError, KeyError, TypeError):
            pass
    return None, None


# ---------------- 能开什么、下载多快 ----------------
SITE_CHECK = os.environ.get('URNODE_SITE_CHECK', '1') != '0'
SITE_EVERY = 86400       # 一条节点一天测一次，每次大约用 5 MB
BROWSER = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36'
_site_slots = threading.Semaphore(2)
_site_checks = set()


def visit(proxy_url, url, *headers, follow=False):
    """像浏览器那样打开一个网页，不登录，也不带任何账号。返回 (状态码, 要转去或最后停在哪个网址, 网页内容)。"""
    cmd = ['curl', '-q', '-sS', '--compressed', '-m', '15', '--config', '-', '--noproxy', '', '-A', BROWSER,
           '-H', 'Accept-Language: en-US,en;q=0.9', '-w', r'\n%{http_code}\t%{redirect_url}\t%{url_effective}']
    cmd += ['-L', '--max-redirs', '5'] if follow else []
    for h in headers:
        cmd += ['-H', h]
    r = subprocess.run(cmd + [url], input='proxy = ' + json.dumps(proxy_url) + '\n',
                       capture_output=True, text=True, errors='replace', timeout=20)
    body, _, foot = r.stdout.rpartition('\n')
    code, to, last = (foot.split('\t') + ['', ''])[:3]
    return (int(code) if code.isdigit() and not r.returncode else 0), to or last, body


def country_in(text, *keys):
    found = re.search(r'"(?:%s)":"([A-Z]{2})"' % '|'.join(keys), text)
    return found[1] if found else ''


# 每个返回 (能不能用, 补一句)。没打开、看不出来的是 None，不猜
def see_chatgpt(ask):
    code, _, text = ask('https://api.openai.com/compliance/cookie_requirements', 'Authorization: Bearer null')
    return (True if code == 200 else False if 'unsupported_country' in text else None), ''


def see_claude(ask):
    code, _, text = ask('https://api.anthropic.com/v1/models')
    return (True if code == 401 else False if code == 403 and 'not allowed' in text else None), ''


def see_netflix(ask):
    """先看一部要买版权的剧，再看一部自制的。"""
    seen = []
    for title in (70143836, 81280792):
        code, _, text = ask(f'https://www.netflix.com/title/{title}', follow=True)
        if code == 200 and 'og:video' in text:
            return True, '只有自制剧' if seen and seen[0] in (200, 403, 404) else ''
        seen.append(code)
    return (False if all(c in (200, 403, 404) for c in seen) else None), ''


def see_youtube(ask):
    code, _, text = ask('https://www.youtube.com/premium', follow=True)
    where = country_in(text, 'countryCode', 'GL')
    return (None if code != 200 or not where else 'not available in your country' not in text), where


def see_tiktok(ask):
    code, to, text = ask('https://www.tiktok.com/', follow=True)
    where = country_in(text, 'region')
    return (True if where else False if code == 200 and to.rstrip('/').endswith('/about') else None), where


def see_google(ask):
    code, to, _ = ask('https://www.google.com/search?q=weather')
    return (False if code == 429 or '/sorry/' in to else True if code == 200 else None), ''


SITES = {'ChatGPT': see_chatgpt, 'Claude': see_claude, 'Netflix': see_netflix, 'YouTube Premium': see_youtube,
         'TikTok': see_tiktok, 'Google': see_google}


def download_mbps(proxy_url):
    """下一个 3 MB 的文件算网速。家里的网有快有慢，时间不同也不一样，只当参考。"""
    try:
        r = subprocess.run(['curl', '-q', '-sS', '-m', '20', '--config', '-', '--noproxy', '', '-o', os.devnull,
                            '-w', '%{speed_download} %{size_download}', 'https://speed.cloudflare.com/__down?bytes=3000000'],
                           input='proxy = ' + json.dumps(proxy_url) + '\n', capture_output=True, text=True, timeout=25)
        speed, size = map(float, r.stdout.split())
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    return round(speed * 8 / 1e6, 1) if size > 300_000 else None


def exit_ip(account):
    return next((r['ip'] for r in recent(account, DOWN_STREAK) if r['ok']), None)


def check_sites(account):
    """这一条能开哪些网站、下载多快。正在用的人不受影响。"""
    p, ip = proxies_mem.get(account), exit_ip(account)
    if not SITE_CHECK or not p:
        return None
    key = (account, p['client_id'], ip)
    with lock:
        if key in _site_checks:
            return None
        _site_checks.add(key)
    try:
        return _check_sites(account, p, ip)
    finally:
        with lock:
            _site_checks.discard(key)


def _check_sites(account, p, ip):
    def look(name):
        try:
            ok, more = SITES[name](lambda url, *h, **k: visit(p['url'], url, *h, **k))
        except (OSError, ValueError, subprocess.TimeoutExpired):
            ok, more = None, ''
        return {'name': name, 'ok': ok, 'note': more}

    with _site_slots:
        if (proxies_mem.get(account) or {}).get('client_id') != p['client_id']:
            return None  # 排队期间已经换掉了
        with ThreadPoolExecutor(max_workers=3) as ex:
            seen = list(ex.map(look, SITES))
        mbps = download_mbps(p['url'])
    if (proxies_mem.get(account) or {}).get('client_id') != p['client_id'] or all(x['ok'] is None for x in seen) and not mbps:
        return None          # 测到一半换了，或者正好断着
    got = {'sites': seen, 'mbps': mbps, 'ip': ip}
    with db() as c:
        c.execute('insert or replace into sites values(?,?,?,?)', (account, p['client_id'], time.time(), json.dumps(got, ensure_ascii=False)))
    return got


def site_results():
    with db() as c:
        return {r['account']: dict(json.loads(r['data']), client_id=r['client_id'], t=r['t']) for r in c.execute('select * from sites')}


def fresh_sites():
    """好着的节点，没测过的、过了一天的、出口 IP 变了的，挨个补测。"""
    if not SITE_CHECK or state['sites_running']:
        return
    state['sites_running'] = True
    try:
        for a in all_accounts():
            acct = a['account']
            p, old = proxies_mem.get(acct), site_results().get(acct, {})
            if (p and acct not in state['redrawing'] and (recent(acct, 1) or [{}])[0].get('ok')
                    and (old.get('client_id') != p['client_id']
                         or time.time() - old['t'] > (SITE_EVERY if old.get('ip') == exit_ip(acct) else 3600))):
                check_sites(acct)
    except Exception as e:
        log('site check error', type(e).__name__)
    finally:
        state['sites_running'] = False


PROXY_TYPES = ('hosting', 'vpn', 'tor', 'socks', 'compromised server', 'inference engine')


def ip_api_fallback(ip, cf_blocked=False):
    """只提供参考资料，不据此确认 IPPure 分数或原生属性。"""
    try:
        ip = str(ipaddress.ip_address(ip))
        url = f'http://ip-api.com/json/{ip}?fields=status,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,hosting,proxy,mobile'
        with _open_http(url, timeout=8) as r:
            j = json.loads(r.read())
        if j.get('status') != 'success':
            return None
        as_str = j.get('as') or ''
        m = re.match(r'AS(\d+)', as_str)
        asn = int(m.group(1)) if m else None
        is_host = bool(j.get('hosting') or j.get('proxy'))

        pc = None
        try:
            pu = f'https://proxycheck.io/v2/{ip}?vpn=1&asn=1&risk=1'
            req = urllib.request.Request(pu, headers={'User-Agent': 'Mozilla/5.0'})
            with _open_http(req, timeout=8) as pr:
                pj = json.loads(pr.read())
            if pj.get('status') == 'ok' and ip in pj:
                pc = pj[ip]
        except Exception:
            pass

        pc_type = (pc or {}).get('type') or ''
        pc_proxy = ((pc or {}).get('proxy') or '').lower() == 'yes'
        pc_risk = (pc or {}).get('risk')
        pc_host = ((pc or {}).get('hostname') or '').lower()
        if pc_type.lower() in PROXY_TYPES or pc_proxy:
            is_host = True

        # 识别 Verizon FiOS / Comcast / AT&T / Charter 等真宽带（即便 proxycheck 标成 Business 也属宽带光纤）
        is_broadband_rdns = any(k in pc_host for k in ('fios', 'comcast', 'charter', 'spectrum', 'cox', 'att', 'cable', 'res', 'dhcp', 'hsd1', 'verizon'))
        is_res = (not is_host) and (pc_type == 'Residential' or is_broadband_rdns)
        return {
            '_source': 'proxycheck' if pc is not None else 'unknown',
            'proxycheck_risk': pc_risk if valid_score(pc_risk) else None,
            'fraudScore': None, 'ip': ip, 'country': j.get('country'),
            'countryCode': j.get('countryCode'), 'region': j.get('regionName'),
            'city': j.get('city'), 'latitude': j.get('lat'), 'longitude': j.get('lon'),
            'timezone': j.get('timezone'), 'asn': asn,
            'asOrganization': j.get('org') or j.get('isp'),
            'isResidential': True if is_res else False if is_host else None,
            'isBroadcast': None,
        }
    except Exception:
        return None


def _json_get(url):
    with _open_http(urllib.request.Request(url, headers={'User-Agent': 'urnode/1'}), timeout=8) as r:
        return json.loads(r.read(200_000))


def second_opinion(ip):
    """IPPure 合格后，再问三家公开库。返回 {'seen': [查到的], 'bad': [判为代理或机房的]}，都查不到时为 None。
    免 Key 接口有每日次数限制，所以同一个 IP 一天只查一次。"""
    ip, key = str(ipaddress.ip_address(ip)), 'second:' + str(ip)
    with db() as c:
        row = c.execute('select t,data from ipcache where ip=?', (key,)).fetchone()
    old = json.loads(row['data']) if row else None
    if old and time.time() - row['t'] < (24 if len(old['seen']) == 3 else 1) * 3600:
        return old if old['seen'] else None

    def proxycheck():
        d = _json_get(f'https://proxycheck.io/v2/{ip}?vpn=1&risk=1')[ip]
        return d['proxy'] == 'yes' or d['type'].lower() in PROXY_TYPES

    def ip2location():
        return _json_get(f'https://api.ip2location.io/?ip={ip}')['is_proxy']

    def ip_api():
        # 它的 hosting 标记会把部分真宽带算进去，只看 proxy
        return _json_get(f'http://ip-api.com/json/{ip}?fields=proxy')['proxy']

    out = {'seen': [], 'bad': []}
    for name, ask in (('proxycheck', proxycheck), ('IP2Location', ip2location), ('ip-api', ip_api)):
        try:
            flagged = ask()
        except (OSError, HTTPException, ValueError, KeyError, TypeError, AttributeError):
            continue
        if type(flagged) is bool:
            out['seen'].append(name)
            if flagged:
                out['bad'].append(name)
    with db() as c:
        c.execute('insert or replace into ipcache values(?,?,?)', (key, time.time(), json.dumps(out)))
    return out if out['seen'] else None


def second_of(rec):
    try:
        return json.loads(rec.get('second') or 'null') or {'seen': [], 'bad': []}
    except (ValueError, TypeError):
        return {'seen': [], 'bad': []}


def verified_ips():
    with db() as c:
        return [dict(r) for r in c.execute('select * from verified_ips order by verified_at desc, ip')]


def update_verification(body):
    raw = body.get('ip')
    if not isinstance(raw, str) or '%' in raw:
        raise ValueError('请输入单个有效 IP')
    try:
        ip = str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        raise ValueError('请输入单个有效 IP') from None
    delete = body.get('delete', False)
    if type(delete) is not bool:
        raise ValueError('删除标志应为布尔值')
    with db() as c:
        if delete:
            c.execute('delete from verified_ips where ip=?', (ip,))
        else:
            fraud = body.get('fraud')
            residential, broadcast = body.get('residential'), body.get('broadcast')
            note = body.get('note', '')
            if type(fraud) is not int or not 0 <= fraud <= 100:
                raise ValueError('IPPure 分数须为 0 到 100 的整数')
            if type(residential) is not bool or type(broadcast) is not bool:
                raise ValueError('请确认住宅和广播属性')
            if not isinstance(note, str) or len(note) > 200:
                raise ValueError('备注须为 200 字以内的文字')
            c.execute('''insert or replace into verified_ips
                         (ip,fraud,residential,broadcast,note,verified_at) values(?,?,?,?,?,?)''',
                      (ip, fraud, residential, broadcast, note.strip(), iso(now())))
        c.execute('delete from ipcache where ip=?', (ip,))
    return ip


def apply_verification(ip, data):
    # Never cache the manual overlay. Each accepted fallback must carry the exact measured IP.
    if not data or not ip or data.get('ip') != ip:
        return None
    if data.get('_source') == 'ippure':
        return data
    if data.get('_source') not in ('proxycheck', 'unknown') or not country_abbr_of(data):
        return data
    with db() as c:
        verified = c.execute('select * from verified_ips where ip=?', (ip,)).fetchone()
    if not verified:
        return data
    return dict(data, _source='ippure_manual', fraudScore=verified['fraud'],
                isResidential=bool(verified['residential']), isBroadcast=bool(verified['broadcast']))


def is_east_ready(data, dist_km):
    return bool(data and data.get('_source') in VERIFIED_SOURCES
                and data.get('isResidential') is True and data.get('isBroadcast') is False
                and country_abbr_of(data) == 'US' and data.get('timezone') == REF_TZ
                and valid_score(data.get('fraudScore')) and data['fraudScore'] <= EAST_FRAUD_MAX
                and dist_km is not None and 0 <= dist_km <= EAST_MAX_KM)


def has_verified_score(rec):
    return bool(rec and rec.get('ok') and rec.get('ip') and rec.get('score_source') in VERIFIED_SOURCES
                and rec.get('residential') == 1 and rec.get('broadcast') == 0
                and valid_score(rec.get('fraud')))


def strict_east(rec):
    return bool(has_verified_score(rec) and rec.get('east_ready')
                and (rec['score_source'] == 'ippure_manual' or not rec.get('cf_challenge'))
                and rec['fraud'] <= EAST_FRAUD_MAX and country_abbr_of(rec) == 'US'
                and rec.get('timezone') == REF_TZ and rec.get('distance_km') is not None
                and 0 <= rec['distance_km'] <= EAST_MAX_KM)


def in_slot_region(slot, rec):
    if slot == 'ca':
        return rec.get('region') == 'California'
    if slot == 'east':
        return (country_abbr_of(rec) == 'US' and rec.get('timezone') == REF_TZ
                and rec.get('distance_km') is not None and rec['distance_km'] <= EAST_MAX_KM)
    return matches_slot_region(slot, rec)


def risk_limit(slot):
    return EAST_FRAUD_MAX if slot == 'east' else (10 if slot == 'ca' else FRAUD_MAX)


def meets(slot, kind, rec, fast_limit=FAST_KEEP_MS):
    if kind == 'fast':
        return bool(rec.get('ok') and rec.get('ip') and rec.get('country') and in_slot_region(slot, rec)
                    and rec.get('added_ms') is not None and rec['added_ms'] <= fast_limit)
    if not has_verified_score(rec) or second_of(rec)['bad']:
        return False
    if slot == 'east':
        return strict_east(rec)
    return in_slot_region(slot, rec) and rec['fraud'] <= risk_limit(slot)


def meets_slot(account, rec):
    return meets(account_slot(account), account_kind(account), rec) and isp_ok(account_isp(account), rec)


def fits(account, rec):
    """查的时候合格，而且合的是现在选的地区、类型和运营商。改了地区，旧结果马上就不算。"""
    return bool(rec.get('qualified')) and meets_slot(account, rec)


def elsewhere(account, rec):
    """出口明明在别的国家：刚改了地区还没抽到，或者它自己挪了。这时候不能顶着新地区的名字给人用。"""
    slot, there = account_slot(account), country_abbr_of(rec)
    want = 'US' if slot in ('ca', 'east') else SLOT_CC.get(slot)
    return bool(want and there) and there != want


def usable(account, p, rs):
    """现在能不能放心自动用，和拿来说话的那次检查。刚断一两次先按上一次通的算，免得手机跟着断。"""
    last = {}
    if p and rs and rs[0].get('client_id') == p.get('client_id'):
        last = next((r for r in rs[:DOWN_STREAK] if r['ok']), {})
    return bool(last) and fits(account, last) and (account_kind(account) == 'fast' or has_verified_score(last)), last


def reject(account, client_id):
    """抽的时候没过关的（比如隔 10 秒 IP 就变了），后面单独查着合格也不算数，免得混进自动订阅。"""
    with lock:
        set_setting('rejected', {**setting('rejected', {}), account: client_id})
        with db() as c:
            c.execute('update probes set qualified=0 where account=? and client_id=?', (account, client_id))


def probe_account(account, wait=False):
    guard = account_lock(account)
    if not guard.acquire(blocking=wait):
        return None
    try:
        if (account in state['redrawing'] or account not in {a['account'] for a in all_accounts()}      # 排队的时候可能刚被移除
                or account in parked()):
            return None
        return _probe_account(account)
    finally:
        guard.release()


def _probe_account(account, up=None, cached=False):
    """查一遍，记下来。up=False：已经确认不通，不再试；cached：同一个 IP 刚查过，就不再问 IPPure。"""
    rec = dict(account=account, t=iso(now()), ok=0, qualified=0, east_ready=0,
               error=None, score_source='unknown', cf_challenge=0, cold_ms=None, warm_ms=None, latency=None, added_ms=None)
    try:
        p = refresh_proxy(account)
    except Exception:
        rec['error'] = KEY_BAD if account in state['key_bad'] else '代理列表获取失败'
        p = proxies_mem.get(account)
    if not p:
        rec['error'] = rec['error'] or NO_PROXY
        save_probe(rec)
        return rec
    rec.update(client_id=p['client_id'], location_name=p.get('location_name'))
    if up is False:
        rec['error'] = '连不上'
        save_probe(rec)
        return rec
    drawing = account in state['redrawing']
    ip, ms = ip_only(p['url'])
    checked_at = time.time()  # 巡检按开始时间排班，查分超时的几十秒也算在这一轮里
    data = old = None
    if ip and (cached or not drawing):
        with db() as c:
            r = c.execute('select t,data from ipcache where ip=?', (ip,)).fetchone()
        if r and checked_at - r['t'] < 24 * 3600:
            try:
                cached = json.loads(r['data'])
            except (ValueError, TypeError):
                cached = None
            if (isinstance(cached, dict) and cached.get('ip') == ip
                    and cached.get('_source') in ('ippure', 'proxycheck', 'unknown')):
                # 参考资料只能短暂复用，不能让一次查询失败变成连续多次查不到分。
                complete = (cached['_source'] == 'ippure' and valid_score(cached.get('fraudScore'))
                            and type(cached.get('isResidential')) is bool and type(cached.get('isBroadcast')) is bool
                            and (not cached.get('_cf_challenge') or account_slot(account) != 'east'))
                old = cached if complete else None
                if checked_at - r['t'] < (IPCACHE_TTL if complete else PROBE_INTERVAL):
                    data = cached
                    rec['cf_challenge'] = int(bool(data.get('_cf_challenge')))
    if data is None:
        data, ms2, err, challenge = purity_lookup(p['url'], 25 if ip else 12)
        rec['cf_challenge'] = int(challenge)
        if data and ip and ip != data['ip']:
            rec['error'] = '探测期间出口 IP 变化，暂不采信纯净度'
            data = None
        elif data:
            if not ip:
                ip, ms = data['ip'], ms2
        elif ip:
            if old:
                data = old          # 评分网站断了：出口没变，一天之内沿用上次查到的分
                rec['cf_challenge'] = int(bool(challenge or old.get('_cf_challenge')))
            else:
                data = ip_api_fallback(ip, cf_blocked=challenge) if setting('second_check', True) else None
            if not data:
                rec['error'] = f'出口已通，纯净度未知：{err}'
                # 手动核验还需要补查地区。其余的记到下一轮，挡住 45 秒内的连续补查。
                with db() as c:
                    if not c.execute('select 1 from verified_ips where ip=?', (ip,)).fetchone():
                        data = {'ip': ip, '_source': 'unknown'}
        else:
            rec['error'] = f'代理检测失败：{err}'
        if data and data is not old and data.get('ip') == ip and data.get('_source') in ('ippure', 'proxycheck', 'unknown'):
            # Whitelist provider data; credentials and manually asserted fields never belong in ipcache.
            fields = ('ip','country','countryCode','region','city','latitude','longitude','timezone',
                      'asn','asOrganization','isResidential','isBroadcast','fraudScore','_source','proxycheck_risk')
            cached = {k: data[k] for k in fields if k in data}
            cached['_cf_challenge'] = challenge
            with db() as c:
                c.execute('insert or replace into ipcache values(?,?,?)', (ip, checked_at, json.dumps(cached)))
    rec.update(ok=int(bool(ip)), ip=ip)
    data = apply_verification(ip, data)
    if data:
        dist = haversine_km(REF_LAT, REF_LON, data.get('latitude'), data.get('longitude'))
        source = data.get('_source', 'unknown')
        rec.update(
            score_source=source, fraud=data.get('fraudScore') if source in VERIFIED_SOURCES else None,
            proxycheck_risk=data.get('proxycheck_risk') if source == 'proxycheck' else None,
            residential=data.get('isResidential') if type(data.get('isResidential')) is bool else None,
            broadcast=data.get('isBroadcast') if type(data.get('isBroadcast')) is bool else None,
            country=data.get('country'), country_code=country_abbr_of(data),
            region=data.get('region'), city=data.get('city'), asn=data.get('asn'),
            org=data.get('asOrganization'), timezone=data.get('timezone'), distance_km=dist,
            east_ready=int(is_east_ready(data, dist)
                             and (source == 'ippure_manual' or not rec['cf_challenge'])),
        )
    fast = account_kind(account) == 'fast'
    if ip and (fast or not drawing or meets_slot(account, rec)):       # 抽的时候，不行的就不测延迟了
        cold, warm = latency_bench(p['url'])
        rec.update(cold_ms=cold, warm_ms=warm,
                   latency=warm if warm is not None else cold if cold is not None else ms)
        if warm is not None and fast:
            entry = entry_rtt(p['server'], p['port'])
            if entry is not None:
                rec['added_ms'] = max(0, round(warm - entry))
    if data:
        rec['qualified'] = int(meets_slot(account, rec))
        if rec['qualified'] and source == 'ippure' and not fast and setting('second_check', True):
            other = second_opinion(ip)
            rec['second'] = json.dumps(other) if other else None
            rec['qualified'] = int(meets_slot(account, rec))
        if rec['qualified'] and setting('rejected', {}).get(account) == rec['client_id']:
            rec['qualified'] = 0
    save_probe(rec)
    return rec


def save_probe(rec):
    cols = ['t', 'account', 'ip', 'fraud', 'residential', 'broadcast', 'country', 'region', 'city', 'asn', 'org',
            'latency', 'ok', 'qualified', 'error', 'location_name', 'timezone', 'distance_km', 'east_ready',
            'client_id', 'country_code', 'score_source', 'cf_challenge', 'proxycheck_risk', 'cold_ms', 'warm_ms', 'added_ms', 'second']
    rec = dict({'score_source': 'unknown', 'cf_challenge': 0}, **rec)
    with db() as c:
        c.execute(f'insert into probes({",".join(cols)}) values({",".join("?" * len(cols))})',
                  [rec.get(k) for k in cols])
    a = rec['account']
    if rec.get('qualified') and has_verified_score(rec) and a not in state['redrawing'] and account_kind(a) == 'home':
        remember_home(a)


def recent(account, n):
    with db() as c:
        return [dict(r) for r in c.execute('select * from probes where account=? order by id desc limit ?', (account, n))]


def current_samples(rs):
    """Newest first. Never join disjoint runs, even when a client ID reappears."""
    if not rs:
        return []
    latest = rs[0]
    cid = latest.get('client_id')
    cutoff = iso(now() - timedelta(hours=2))
    samples = []
    for r in rs:
        if r.get('t') and r['t'] < cutoff:
            break
        if (r.get('client_id') or None) != (cid or None):
            break
        if not cid and r.get('location_name') != latest.get('location_name'):
            break
        samples.append(r)
    return samples


def live_samples(account, proxy):
    """Keep historical measurements intact, but never serve a revoked verification."""
    with db() as c:
        rows = c.execute('''select * from probes where account=? and t>=? order by id desc''',
                         (account, iso(now() - timedelta(hours=2))))
        rs = current_samples([dict(row) for row in rows])
        if rs and proxy and rs[0].get('client_id') and rs[0]['client_id'] != proxy.get('client_id'):
            return []
        current = next((r for r in rs if r['ok'] and r['ip']), None)
        if current and current['score_source'] == 'ippure_manual':
            verified = c.execute('select * from verified_ips where ip=?', (current['ip'],)).fetchone()
            if not verified or any(current[k] != verified[k] for k in ('fraud','residential','broadcast')):
                current.update(score_source='unknown', fraud=None, residential=None, broadcast=None,
                               qualified=0, east_ready=0, error='核验已变更，等待复测')
        return rs


def entry_rtt(host, port):
    """TCP connect time to the URnetwork entry, best of two."""
    best = None
    for _ in range(2):
        t0 = time.monotonic()
        try:
            socket.create_connection((host, port), timeout=5).close()
        except OSError:
            continue
        ms = (time.monotonic() - t0) * 1000
        best = ms if best is None else min(best, ms)
    return best


def benchmark_stats(rows, key):
    values = sorted(r[key] for r in rows if r.get('ok') and type(r.get(key)) in (int, float)
                    and math.isfinite(r[key]) and r[key] > 0)
    if not values:
        return None, None
    n = len(values)
    # Median and nearest-rank P95. Never treat a new second connection as a warm one.
    return round((values[(n-1)//2] + values[n//2]) / 2), values[math.ceil(.95*n)-1]


def ai_quality(latest, availability, same_ip, p50, p95):
    if not latest or not latest.get('ok') or not same_ip:
        return 0

    def scale(value, fast, slow):
        return 0 if value is None else max(0, min(1, (slow - value) / (slow - fast)))

    # 30 reachability, 20 identity, 30 warm latency, 12 quality, 4 distance, 4 CF.
    # Missing measurements earn no points. This score never grants eligibility.
    score = .30 * availability + .20 * same_ip
    score += 12 * scale(p50, 200, 650) + 18 * scale(p95, 300, 1200)
    if has_verified_score(latest):
        score += 12 * scale(latest['fraud'], 0, 30)
    score += 4 * scale(latest.get('distance_km'), 50, 5000)
    if not latest.get('cf_challenge'):
        score += 4
    return max(0, min(100, round(score)))


def stability_stats(rs):
    samples = current_samples(rs)
    ips = [r['ip'] for r in samples if r.get('ok') and r.get('ip')]
    n = len(samples)
    streak = 0
    for r in samples:
        if not r.get('qualified'):
            break
        streak += 1
    avail = round(100 * sum(bool(r.get('ok')) for r in samples) / n, 2) if n else None
    same = round(100 * ips.count(ips[0]) / len(ips), 2) if ips else None
    p50, p95 = benchmark_stats(samples, 'warm_ms')
    cold, _ = benchmark_stats(samples, 'cold_ms')
    return {
        'sample_count': n, 'streak_ok': streak,
        'availability_pct': avail, 'same_ip_pct': same,
        'qualified_pct': round(100 * sum(bool(r.get('qualified')) for r in samples) / n, 2) if n else None,
        'ip_changes': sum(a != b for a, b in zip(ips, ips[1:])),
        'warm_p50_ms': p50, 'warm_p95_ms': p95, 'cold_p50_ms': cold,
        'ai_score': ai_quality(samples[0] if n else None, avail, same, p50, p95),
    }


def no_reason(account, last):
    return '抽的时候没过关' if setting('rejected', {}).get(account) == last.get('client_id') else '资料不全'


def exit_kind(rec):
    return '广播' if rec.get('broadcast') else {1: '住宅', 0: '机房'}.get(rec.get('residential'), '类型未知')


def judge(account, rs=None):
    if rs is None:
        rs = live_samples(account, proxies_mem.get(account))
    if not rs:
        return 'unknown', '还没查', 0
    last = rs[0]
    streak = 0
    for r in rs:
        if r['ok']:
            break
        streak += 1
    if not last['ok']:
        st = 'down' if streak >= DOWN_STREAK else 'bad'
        return st, (last['error'] or '不通') + (f'（连续 {streak} 次）' if streak > 1 else ''), streak
    cf = ' · 被人机验证拦了' if last.get('cf_challenge') else ''
    kind = exit_kind(last)
    if account_kind(account) == 'fast':
        added = last.get('added_ms')
        if fits(account, last):
            return 'ok', f'低延迟 · {kind} · 比入口多 {added}ms', 0
        slot = account_slot(account)
        why = [] if in_slot_region(slot, last) else [f'地区不符（当前 {last.get("country") or "未知"}，目标 {SLOT_SHORT.get(slot, slot)}）']
        if added is None:
            why.append('没测到延迟')
        elif added > FAST_KEEP_MS:
            why.append(f'比入口慢了 {added}ms，超过 {FAST_KEEP_MS}ms')
        if not isp_ok(account_isp(account), last):
            why.append(f'运营商不符（当前 {last.get("org") or "未知"}）')
        return 'bad', '，'.join(why) or no_reason(account, last), 0
    if last.get('score_source') not in VERIFIED_SOURCES or not valid_score(last['fraud']):
        ref = 'IPPure 暂时查不到它的分' if last.get('score_source') == 'proxycheck' else '还没查到风险分'
        return 'bad', (last['error'] or ref) + cf, 0
    dist = f' · 离参考城市 {last["distance_km"]}km' if last.get('distance_km') is not None and account_slot(account) == 'east' else ''
    manual = last['score_source'] == 'ippure_manual'
    if fits(account, last):
        tag = '美东合格 · ' if strict_east(last) else ''
        source = '手动填的分' if manual else '风险分'
        return 'ok', f'{tag}{kind} · {source} {last["fraud"]}{dist}{cf}', 0
    slot = account_slot(account)
    why = ['被人机验证拦了'] if cf else []
    if last['broadcast']:
        why.append('挂着当地的名，机器不在那儿')
    elif last['residential'] == 0:
        why.append('是机房 IP')
    elif last['residential'] is None or last['broadcast'] is None:
        why.append('还没查清 IP 类型')
    lim = risk_limit(slot)
    if last['fraud'] > lim:
        why.append(f'风险分 {last["fraud"]}，要 {lim} 以内')
    if slot == 'east' and (manual or not cf) and not strict_east(last) and has_verified_score(last) and last['fraud'] <= lim:
        why.append(f'离美东参考城市太远（{last.get("region") or "?"}{dist}）')
    elif slot == 'ca' and last.get('region') != 'California':
        why.append(f'不在加州（{last.get("region") or "?"}）')
    elif slot in SLOT_COUNTRY_MATCH and not matches_slot_region(slot, last):
        why.append(f'地区不符（当前 {last.get("country") or last.get("city") or "?"}，目标 {SLOT_LABEL[slot]}）')
    if second_of(last)['bad']:
        why.append('、'.join(second_of(last)['bad']) + ' 说是代理或机房')
    if not isp_ok(account_isp(account), last):
        why.append(f'运营商不符（当前 {last.get("org") or "未知"}）')
    return 'bad', '，'.join(why) or no_reason(account, last), 0


# ---------------- redraw ----------------
_loc_cache = {}


def find_locs(query):
    hit = _loc_cache.get(query)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    d = api(None, 'POST', '/network/find-provider-locations', {'query': query, 'require_modern_provider': True})
    _loc_cache[query] = (time.time(), d.get('locations') or [])
    return _loc_cache[query][1]


def region_list():
    """可选地区和 URnetwork 当前在线数。查询失败时仍返回地区，只是没有数量。"""
    try:
        live = {l['country_code']: l.get('provider_count') for l in find_locs('') if l.get('location_type') == 'country'}
    except Exception:
        live = {}
    names = {('can' if cc == 'ca' else cc): en for cc, _, en in COUNTRIES}
    return [{'slot': k, 'target': t, 'label': SLOT_SHORT[k], 'en': names.get(k, ''),
             'measured': dict(zip(('home_draws', 'home', 'home_sec', 'fast_draws', 'fast', 'ms', 'seen'), MEASURED[k])) if k in MEASURED else None,
             'online': live.get(SLOT_CC[k].lower(), 0 if live else None) if k in SLOT_CC else None,
             'isps': [n for n, v in ISPS.items() if v[0] == ('us' if k in ('east', 'ca') else k)]}
            for k, t in SLOT_TARGET.items()]


def location_counts(exclude_account=None):
    counts = {}
    with lock:
        for acct, p in proxies_mem.items():
            if acct != exclude_account and p.get('location_name'):
                nm = p['location_name']
                counts[nm] = counts.get(nm, 0) + 1
    return counts


def find_homes(location_id, location_type='city'):
    """某地此刻在线的每一户：[(provider, 估算带宽)]；None 表示查询失败。"""
    if not location_id or location_type not in ('city', 'region', 'country'):
        return []
    try:
        result = api(None, 'POST', '/network/find-providers2', {
            'specs': [{'location_id': location_id}], 'count': 200, 'strict': True,
            'rank_mode': 'quality', 'require_modern_provider': True, 'ip_family': 'v4-capable',
        }, timeout=8)
        if not isinstance(result, dict) or result.get('error') or not isinstance(result.get('providers'), list):
            return None
        homes = {}
        for provider in result['providers']:
            if not isinstance(provider, dict):
                continue
            loc = provider.get('location')
            cid = provider.get('client_id')
            if (not isinstance(cid, str) or not cid.strip() or provider.get('network_only')
                    or provider.get('match') or not isinstance(loc, dict)
                    or loc.get(location_type + '_location_id') != location_id):
                continue
            speed = provider.get('estimated_bytes_per_second')
            if (type(speed) not in (int, float) or not math.isfinite(speed)
                    or provider.get('has_estimated_bytes_per_second') is False):
                speed = 0
            homes[cid] = speed
        return list(homes.items())
    except (OSError, RuntimeError, ValueError, TypeError, OverflowError):
        return None


def bad_homes(kind):
    with db() as c:
        return {r['provider'] for r in c.execute("select provider from badhome where kind in ('', ?) and until>?",
                                                 (kind, time.time()))}


def mark_bad_home(provider, kind, rec):
    """只跳过这一户，不连累同城其他人。连不上很可能只是临时下线，机房则基本不会变。"""
    if not rec.get('ok'):
        kind, hours = '', 6
    else:
        hours = 7 * 24 if (kind.startswith(('isp:', 'slot:')) or kind == 'home' and rec.get('residential') == 0
                           and rec.get('score_source') in VERIFIED_SOURCES) else 24
    with db() as c:
        c.execute('delete from badhome where until<?', (time.time(),))
        c.execute('insert or replace into badhome values(?,?,?)', (provider, kind, time.time() + hours * 3600))


def save_home(account, provider, loc, client_id):
    with db() as c:
        if provider and client_id:
            c.execute('insert or replace into homes values(?,?,?,?)', (account, provider, json.dumps(loc), client_id))
        else:
            c.execute('delete from homes where account=?', (account,))


def active_homes():
    """account -> 当前代理锁定的那一户。代理被换过的旧记录不算。"""
    with lock:
        live = {a: p.get('client_id') for a, p in proxies_mem.items()}
    with db() as c:
        return {r['account']: dict(provider=r['provider'], loc=json.loads(r['loc']))
                for r in c.execute('select * from homes') if live.get(r['account']) == r['client_id']}


def find_providers2_check(city_id, location_type='city', speeds=None, kind='home', skip=()):
    """True = exact supply, False = empty, None = discovery unavailable."""
    homes = find_homes(city_id, location_type)
    if homes is None:
        return None
    bad = bad_homes(kind) if homes else ()
    left = [speed for provider, speed in homes if provider not in bad and provider not in skip]
    if not left:
        return False
    if speeds is not None:
        speeds[city_id] = max(left)
    return True


def draws(pool, kind, skip):
    """依次给出 (地点, 哪一户)。查不到名单时哪一户为 None，由 URnetwork 在当地随机分配。"""
    left, skip = {}, skip | bad_homes(kind)
    for turn in range(REDRAW_MAX):
        found = False
        for loc in pool:
            key = loc['location_id']
            if key not in left:
                homes = find_homes(key, loc.get('location_type') or 'city')
                if homes is not None:
                    homes = [h for h in homes if h[0] not in skip]
                    random.shuffle(homes)
                    if kind == 'fast':
                        homes.sort(key=lambda h: -h[1])
                left[key] = homes
            homes = left[key]
            if homes is None:
                if loc.get('by_home'):
                    continue
                if turn and (loc.get('provider_count') or 0) <= 5:
                    continue
                provider = None
            elif homes:
                provider = homes.pop(0)[0]
                if provider in skip:
                    continue
                skip.add(provider)
            else:
                continue
            found = True
            yield loc, provider
        if not found:
            return


def fast_pool(target):
    """低延迟模式：不看住宅与否，供应多、估算带宽高的地点优先。"""
    if target == 'EAST':
        names, cc, states = [x for t in EAST_TIERS[:2] for x in t], 'us', {x for t in EAST_TIERS[:2] for x in t}
    elif target == 'CA':
        names, cc, states = ['California'], 'us', {'California'}
    elif target == 'US':
        # 离入口近的西部州优先
        names, cc, states = ['California', 'Nevada', 'Oregon', 'Washington', 'Arizona', 'Texas'], 'us', None
    else:
        (names, cc), states = COUNTRY_QUERY[target], None
    raw = {}
    for name in names:
        try:
            for l in find_locs(name):
                if (l.get('location_id') and l.get('name') and l['country_code'] == cc and (l.get('provider_count') or 0) > 0
                        and (states is None or l.get('region') in states)):
                    raw[l['location_id']] = l
        except Exception:
            pass
    with db() as c:
        bad = {r['location_id'] for r in c.execute('select location_id from badloc where t>?', (time.time() - 12 * 3600,))}
    locs = [l for k, l in raw.items() if 'fast:' + k not in bad]
    cities = [l for l in locs if l['location_type'] == 'city'] or locs
    cities.sort(key=lambda l: -(l.get('provider_count') or 0))
    checked, speeds, deadline = [], {}, time.monotonic() + 45
    for loc in cities[:16]:
        if time.monotonic() >= deadline or len(checked) >= REDRAW_MAX:
            break
        if find_providers2_check(loc['location_id'], loc['location_type'], speeds, 'fast') is not False:
            checked.append(loc)
    return sorted(checked, key=lambda l: -speeds.get(l['location_id'], 0))


def candidate_pool(target, exclude_account=None, kind='home', skip=()):
    if kind == 'fast':
        return fast_pool(target)
    with db() as c:
        bad = {r['location_id'] for r in c.execute('select location_id from badloc where t>?', (time.time() - 12 * 3600,))}
    loc_cnt = location_counts(exclude_account)
    seen, fresh, fallback, bands = set(), [], [], {}
    band, us = 0, target in ('US', 'CA', 'EAST')

    def push_group(locs, max_prov=5):
        nonlocal band
        band += 1
        grp_fresh, grp_fb = [], []
        for l in locs:
            if not l.get('location_id') or not l.get('name') or l['location_id'] in seen or l['location_id'] in bad:
                continue
            pc = l.get('provider_count') or 0
            if pc <= 0 or pc > max_prov:
                continue
            if us:
                if l.get('location_type') != 'city':
                    continue
                # 不止一户的城市混着机房，只按户抽，不让 URnetwork 随机分配
                l = dict(l, by_home=True) if pc > 1 else l
            seen.add(l['location_id'])
            bands[l['location_id']] = (band, pc != 1, pc > 2)
            cnt = loc_cnt.get(l['name'], 0)
            if cnt == 0:
                grp_fresh.append(l)
            elif cnt < MAX_PER_CITY:
                grp_fb.append((cnt, l))
            # cnt >= MAX_PER_CITY 直接跳过，防止 9 个号全扎堆同一台家庭路由器
        random.shuffle(grp_fresh)
        # 严格把 provider_count == 1 的纯单户小城排最前，最大程度防止城内混有机房来回跳
        grp_fresh.sort(key=lambda l: ((l.get('provider_count') or 99) != 1, (l.get('provider_count') or 99) > 2))
        fresh.extend(grp_fresh)
        random.shuffle(grp_fb)
        grp_fb.sort(key=lambda x: x[0])
        fallback.extend(l for _, l in grp_fb)

    def push_us(*tiers):
        """只有一户的城市最不容易混进机房，先抽；6 户以上的城市实测 16 抽没有住宅，只用来垫底；同一档内随机，免得大家挤到同几户。"""
        def dc(l):
            return re.sub(r' \(.*', '', l.get('name') or '') in US_DATACENTER.get(l.get('region'), ())
        good = [[l for l in locs if not dc(l)] for locs in tiers]
        for locs in good:
            for low, high in ((1, 1), (2, 5)):
                push_group([l for l in locs if low <= (l.get('provider_count') or 0) <= high], max_prov=high)
        push_group([l for locs in good for l in locs], max_prov=100)
        push_group([l for locs in tiers for l in locs if dc(l)], max_prov=100)

    if target == 'EAST':
        tiers = []
        for tier in EAST_TIERS:
            tier_locs = []
            for s in tier:
                try:
                    tier_locs += [l for l in find_locs(s) if l['country_code'] == 'us'
                                  and l['location_type'] == 'city' and l.get('region') == s]
                except Exception:
                    pass
            tiers.append(tier_locs)
        push_us(*tiers)
    elif target == 'CA':
        locs = [l for l in find_locs('California') if l['country_code'] == 'us'
                and l.get('region') == 'California' and l['location_type'] == 'city']
        push_us(locs)
    elif target == 'US':
        # 一次查询就包含全美城市，加州也在内
        push_us([l for l in find_locs('United States') if l['country_code'] == 'us'])
    else:
        qs, cc = COUNTRY_QUERY[target]
        raw = []
        for q in qs:
            try:
                raw += [l for l in find_locs(q) if l['country_code'] == cc]
            except Exception:
                pass
        # 优先 n<=5 的具体小城市（避开 Hong Kong n=330 等机房池），最后才 fallback 到 region/country
        cities_small = [l for l in raw if l['location_type'] == 'city' and (l.get('provider_count') or 0) <= 5]
        cities_mid = [l for l in raw if l['location_type'] == 'city' and 5 < (l.get('provider_count') or 0) <= 25]
        regs_ctry = [l for l in raw if l['location_type'] in ('region', 'country') and (l.get('provider_count') or 0) <= 30]
        push_group(cities_small, max_prov=5)
        push_group(cities_mid, max_prov=25)
        push_group(regs_ctry, max_prov=30)
        # 有的国家只有一个大城市有供应，前面都没有时才用
        push_group([l for l in raw if l['location_type'] == 'city'], max_prov=10 ** 9)
    pool = fresh + fallback
    # Keep district and single-provider priority. Speed is only a tie-breaker.
    checked, speeds = [], {}
    unused = {l['location_id'] for l in fresh}
    deadline = time.monotonic() + 45
    for i, loc in enumerate(pool):
        if time.monotonic() >= deadline:
            break
        result = find_providers2_check(loc['location_id'], loc['location_type'], speeds, skip=skip)
        if result is None:
            # Fail soft only on service failure. Do not re-add proven empty locations.
            return (checked + pool[i:])[:REDRAW_MAX]
        if result:
            checked.append(loc)
            if len(checked) >= REDRAW_MAX:
                break
    return sorted(checked, key=lambda l: (l['location_id'] not in unused, bands[l['location_id']],
                                          -speeds.get(l['location_id'], 0)))


def create_proxy(account, loc, provider=None):
    loc_obj = {'connect_location_id': {'client_id': provider}} if provider else {
        'connect_location_id': {'location_id': loc['location_id']},
        'name': loc['name'],
        'location_type': loc['location_type'],
        'country_code': loc['country_code'],
        'provider_count': loc.get('provider_count') or 0,
    }
    for k in ('city', 'region', 'country', 'city_location_id', 'region_location_id', 'country_location_id'):
        v = loc.get(k)
        if v and not provider:
            loc_obj[k] = v
    if not provider and loc['location_type'] == 'city' and 'city_location_id' not in loc_obj:
        loc_obj['city_location_id'] = loc['location_id']
    body = {
        'description': f'HTTPS proxy · {loc["name"]}', 'device_spec': 'resident proxy',
        'proxy_config': {'initial_device_state': {
            'location': loc_obj,
            # 关键：固定单节点质量窗口，阻止 URnetwork 自动塞入附近 Ashburn AWS / Oracle 机房节点轮换
            'performance_profile': {
                'window_type': 'quality',
                'window_size': {
                    'window_size_min': 1,
                    'window_size_max': 1,
                    'window_size_hard_max': 1,
                    'keep_healthiest_count': 1,
                },
            },
        }},
    }
    r = api(account, 'POST', '/network/auth-client', body)
    if r and r.get('error'):
        raise RuntimeError('建代理失败，请核对账号与配额')
    state['keepers'].add(account)


def remove_proxies(account, client_id=None, job=None):
    guard = account_lock(account)
    if not guard.acquire(blocking=False):
        raise RuntimeError('该账号正在操作')
    try:
        if protected(account):
            raise RuntimeError('该节点已锁定或已停止重抽，禁止删除')
        expected = (proxies_mem.get(account) or {}).get('client_id')
        p = refresh_proxy(account)
        stand_aside(account)
        if p and client_id is None and (expected or job) and expected != p['client_id']:     # 抽的时候，不认识的也不删
            raise Replaced('托管实例已变化，请复测后再操作')
        if not p:
            return
        ids = p['all_client_ids']
        if client_id is None and len(ids) != 1:
            raise RuntimeError('账号有多个托管代理，必须明确指定 client_id')
        cid = client_id if client_id is not None else p['client_id']
        if not cid or cid not in ids:
            raise RuntimeError('指定客户端不属于该账号的托管代理')
        for other in (pinned_set() | LOCKED) - {account, *state['network']}:
            # 锁着的名字上次用的就是这条，重启以后还没查到它：先认清是不是同一个账号，别把它的删了
            if any(r['client_id'] == cid for r in recent(other, 1)):
                refresh_proxy(other)
                stand_aside(account)
        if job:
            pause(job, 0)       # 查名单要几秒，这中间被叫停就别删了
        r = api(account, 'POST', '/network/remove-client', {'client_id': cid})
        if r and r.get('error'):
            raise RuntimeError('托管代理删除请求失败')
        with lock:
            if p['client_id'] == cid:
                proxies_mem.pop(account, None)
            else:
                p['all_client_ids'] = [i for i in ids if i != cid]
    finally:
        guard.release()


def qualified_ips(slot, exclude=None):
    ips = set()
    with lock:
        active = dict(proxies_mem)
        busy = set(state['redrawing'])
    for a in all_accounts():
        acct = a['account']
        p = active.get(acct)
        if not p or acct == exclude or acct in busy or a['slot'] != slot or account_kind(acct) == 'fast':
            continue
        rows = live_samples(acct, p)
        if not rows or not rows[0]['qualified'] or rows[0]['client_id'] != p.get('client_id'):
            continue
        if meets_slot(acct, rows[0]):
            ips.add(rows[0]['ip'])
    return ips


def ca_count(exclude=None):
    return len(qualified_ips('ca', exclude))


def east_count():
    return len(qualified_ips('east'))


# ---------------- 抽取 ----------------
class Stopped(Exception):
    """点了停，或者改了地区：手上这一家不用查完了。"""


class Replaced(RuntimeError):
    """账号里的代理在别处换过，不是刚才那条了。"""


class Held(str):
    """一句说明，意思是账号里那条先留着，这一趟到此为止。"""


def reserve(account):
    """占住这个账号。正在抽的那边会看到自己作废了，自己退出。"""
    with lock:
        halt(account)
        job = state['jobs'][account] = threading.Event()
        state['redrawing'].add(account)
        state['progress'][account] = '马上开始'
    return job


def halt(account):
    with lock:
        job = state['jobs'].pop(account, None)
        if job:
            job.set()
        state['redrawing'].discard(account)
        state['progress'].pop(account, None)


def release(account, job):
    with lock:
        if state['jobs'].get(account) is job:
            halt(account)


def tell(account, job, text):
    with lock:
        if state['jobs'].get(account) is job:
            state['progress'][account] = text


def pause(job, seconds):
    """等几秒，中途被叫停就马上退出。"""
    for _ in range(round(seconds * 2)):
        if job.is_set():
            raise Stopped
        time.sleep(.5)
    if job.is_set():
        raise Stopped


def stop_redraw(account):
    """停下，而且不再自己抽，直到用户再点抽。"""
    with lock:
        require_account(account)
        if account in LOCKED:
            raise ValueError('这个节点永久保留，不参与重抽')
        drawing = account in state['redrawing']
        halt(account)
        state['cooldown'].pop(account, None)
        set_setting('pinned_accounts', sorted(pinned_set() | {account}))
    if drawing:        # 看看手上剩下的这条能不能用
        threading.Thread(target=probe_account, args=(account, True), daemon=True).start()


@contextmanager
def take_over(account, seconds=90):
    """换凭据之前：先叫停正在抽的，再等手头的检查结束。"""
    halt(account)
    guard = account_lock(account)
    if not guard.acquire(timeout=seconds):
        raise AccountInputError('这个账号还在忙，过一分钟再试')
    try:
        yield
    finally:
        guard.release()


def schedule_redraw(account, reason, target, slot=None, kind=None, isp=None):
    """开始抽，抽到有为止。正在抽的会停下，按新的来；正在检查的，等它查完就开始。"""
    if target not in VALID_TARGETS:
        raise ValueError('没有这个地区')
    if kind is not None and kind not in KINDS:
        raise ValueError('没有这种节点')
    isp = isp if isp is None else clean_isp(isp)
    auto = reason in ('自动', '批量修复')
    with lock:
        require_account(account)
        # 查入口或读检测记录时，用户可能已经点了换地区或停止。
        if account in LOCKED or auto and (protected(account) or account in state['redrawing']):
            raise ValueError('这个节点不参与重抽')
        stand_aside(account)
        if slot is not None:
            save_slot(account, slot)
        if isp is not None:
            set_account_isp(account, isp)
        if kind is not None:
            set_account_kind(account, kind)
        if not auto:     # 用户亲手点的：之前停过也重新开始，等待时间清零
            set_setting('pinned_accounts', sorted(pinned_set() - {account}))
            state['cooldown'].pop(account, None)
        job = reserve(account)
    try:
        threading.Thread(target=hunt, args=(account, reason, target, job), daemon=True).start()
    except RuntimeError:
        release(account, job)
        raise


def hunt(account, reason, target, job):
    with account_lock(account):       # 正在检查的话，等它查完
        try:
            if job.is_set():          # 排队时就取消了，不能再去刷新后来接入的账号
                return
            run_rounds(account, reason, target, job)
        finally:
            release(account, job)


def redraw(account, reason='手动', target='auto'):
    """只抽一轮，抽完才返回 (抽到没有, 说明)。"""
    if not isinstance(target, str) or target not in VALID_TARGETS:
        return False, '没有这个地区'
    try:
        with idle_account(account):
            if protected(account):
                return False, '这个节点停了重抽，先恢复再抽'
            stand_aside(account)
            job = reserve(account)
            try:
                return run_rounds(account, reason, target, job, once=True)
            finally:
                release(account, job)
    except ValueError as e:
        return False, str(e)


def run_rounds(account, reason, target, job, once=False):
    """抽到有为止：一轮没有就歇几秒接着抽，连着几轮都没有才慢下来（见 REST）。"""
    state['round'][account] = dict(job=job, t=time.time(), draws=[], slot=TARGET_TO_SLOT.get(target, account_slot(account)),
                                   kind=account_kind(account), isp=bool(account_isp(account)))
    ok, msg = False, '停了'
    try:
        pause(job, 0)
        while True:
            ok, msg, wait = _redraw(account, reason, target, job)
            if ok or once or wait is None or wait > 60:
                break
            tell(account, job, '这几家都不行，马上接着抽')
            pause(job, wait)
            if reason == FIRST_DRAW_REASON:
                reason = '接着抽'
    except Stopped:
        try:
            refresh_proxy(account)       # 记下刚建的那条，下次才知道是自己建的
        except Exception:
            pass
    finish_round(account, ok)
    return ok, msg


def cool_down(account, least=0, job=None):
    """又一轮没抽到。返回隔几秒再抽：先连着抽，几轮都没有再慢下来。"""
    with lock:
        if job and job.is_set():
            raise Stopped
        fails = state['cooldown'].get(account, (0, 0))[0] + 1
        wait = max(least, REST[min(fails, len(REST)) - 1])
        state['cooldown'][account] = fails, time.time() + wait
        return wait


def needs_review(r, slot):
    """只有参考资料时先复核。评分服务断了，不能只凭备用库的标记删代理。"""
    source = r.get('score_source')
    if source not in VERIFIED_SOURCES:
        return True
    if r.get('residential') == 0 or r.get('broadcast') == 1:
        return False
    if not valid_score(r.get('fraud')):
        return True
    # 超分已能定论。只有美东要求两个地址都没遇到人机验证。
    return r['fraud'] <= risk_limit(slot) and (
        r.get('residential') is None or r.get('broadcast') is None
        or slot == 'east' and source == 'ippure' and bool(r.get('cf_challenge')))


def ippure_up():
    """IPPure 本身能不能用。它好好的而这一条查不出来，就是这一条的问题。"""
    for host in ('my.ippure.com', 'api.ippure.com'):
        try:
            if valid_score(_json_get(f'https://{host}/v1/info').get('fraudScore')):
                return True
        except (OSError, HTTPException, ValueError, AttributeError):
            pass
    return False


def scoring_steady():
    """从断开后第一次查通算起，留两轮巡检的时间。两次检查之间可能停了很久。"""
    if not ippure_up():
        state['scoring_down'] = None  # 还没见到恢复
        return False
    if 'scoring_down' in state:
        at = time.monotonic()
        if state['scoring_down'] is None:
            state['scoring_down'] = at
        if at - state['scoring_down'] < 2 * PROBE_INTERVAL:
            return False
        del state['scoring_down']
    return True


def wait_up(account, job):
    """刚建好的代理一般几秒就通。通了马上往下查，BOOT_S 秒还不通就算连不上，不干等。"""
    end, p = time.monotonic() + BOOT_S, None
    while time.monotonic() < end:
        pause(job, 2)
        try:
            p = p or refresh_proxy(account)
        except Exception:
            continue
        if p and ip_only(p['url'], 8)[0]:
            return True
    return False


def check_new(account, slot, kind, job):
    """查刚建好的这一条。已经看得出不行的不再查第二遍；资料没查全的，多问两遍。"""
    up = wait_up(account, job)
    made = (proxies_mem.get(account) or {}).get('client_id')

    def look(up=None):
        rec = _probe_account(account, up)
        if made and rec.get('client_id') and rec['client_id'] != made:
            raise Replaced
        return rec
    rec = look(up)
    for seconds in ((5, 15) if kind == 'home' else (5,)) if up else ():
        if rec['qualified'] or rec['ok'] and not (needs_review(rec, slot) if kind == 'home' else in_slot_region(slot, rec)):
            break
        pause(job, seconds)
        rec = look()
    return rec


def _redraw(account, reason, target, job):
    """抽一轮，最多 REDRAW_MAX 家。返回 (抽到没有, 说明, 隔几秒接着抽)；最后一项是 None 就先别接着抽。"""
    try:
        frm = (proxies_mem.get(account) or {}).get('location_name') or '?'
        fresh = reason == FIRST_DRAW_REASON or not proxies_mem.get(account)   # 开抽时账号里还没有代理
        slot, kind, isp = account_slot(account), account_kind(account), account_isp(account)
        tell(account, job, '正在看现在谁在线')
        if target == 'auto':
            if slot in SLOT_TARGET:
                targets = [SLOT_TARGET[slot]]
            else:
                targets = (['CA'] if ca_count(exclude=account) < MIN_CA else ['EAST', 'HK', 'TW', 'SG', 'JP', 'TR'])
        else:
            targets = [target]
        attempts, homes, back = 0, active_homes(), []
        if reason == '自动' and account in homes:
            home, last = homes[account], (recent(account, 1) or [{}])[0]
            if last.get('ok'):
                mark_bad_home(home['provider'], kind, last)
            elif home['provider'] not in bad_homes(kind):
                back = [(home['loc'], home['provider'])]   # 断线先接回原来那户
        mine = {homes[account]['provider']} if account in homes else set()
        used = {h['provider'] for h in homes.values()}
        # 已知运营商或地区对不上的那几户
        wrong = (bad_homes('isp:' + isp) if isp else set()) | {p for t in targets for p in bad_homes('slot:' + t)}

        def options(tcode):
            if tcode == targets[0]:
                yield from back
            pool = candidate_pool(tcode, exclude_account=account, kind=kind, skip=wrong)
            pause(job, 0)
            yield from draws(pool, kind, used | wrong)
            if used - mine:
                yield from draws(pool, kind, mine | wrong)   # 没有别的户了，才和自己的其他号共用

        for tcode in targets:
            for loc, provider in options(tcode):
                if attempts >= REDRAW_MAX:
                    break
                attempts += 1
                nth = len(state['round'][account]['draws']) + 1
                tell(account, job, f'第 {nth} 家 · 正在连 {loc["name"]}')
                try:
                    if reason == '自动' and not setting('auto_redraw', True):
                        return False, '自动重抽已关闭', None
                    if fresh and attempts == 1:
                        # Discovery can take a while. Do not delete a proxy created in the meantime.
                        if refresh_proxy(account):
                            note = '已检测到新的托管代理，保留并等待巡检'
                            add_redraw_log(account, frm, loc['name'], '待复核', note)
                            return False, Held(note), None
                        stand_aside(account)
                    else:
                        remove_proxies(account, job=job)
                        pause(job, 2)
                    pause(job, 0)
                    create_proxy(account, loc, provider)
                except (Stopped, Replaced):
                    raise
                except Exception as e:
                    if job.is_set():
                        raise Stopped from None
                    if account in state['key_bad']:
                        add_redraw_log(account, frm, loc['name'], '失败', KEY_BAD + '，换一个才能接着抽')
                        return False, KEY_BAD + '，换一个才能接着抽', cool_down(account, 900, job)
                    # An ambiguous create timeout may already have created a new proxy.
                    add_redraw_log(account, frm, loc['name'], '失败', f'托管代理操作失败（{type(e).__name__}），歇一会儿再抽')
                    return False, 'ur.io 那边没建成代理，歇一会儿再抽', cool_down(account, 60, job)
                tell(account, job, f'第 {nth} 家 · 正在查 {loc["name"]}')
                rec = check_new(account, TARGET_TO_SLOT.get(tcode), kind, job)
                pause(job, 0)
                save_home(account, provider, loc, rec.get('client_id'))
                back_home = bool(back) and provider == back[0][1]
                dist = f' {rec["distance_km"]}km' if rec.get('distance_km') is not None else ''
                score = f' 风险分 {rec["fraud"]}' if rec.get('fraud') is not None else ''
                added = f' 比入口多 {rec["added_ms"]}ms' if rec.get('added_ms') is not None else ''
                note = (f'第 {nth} 抽（{reason}/{tcode}）'
                        f'{exit_kind(rec) if rec.get("ok") else ""}{score} {rec.get("city") or ""} {rec.get("region") or ""}{dist}{added}').strip()
                limit = FAST_FIRST_MS + FAST_STEP_MS * (attempts - 1)

                def check_acc(r):
                    return meets(TARGET_TO_SLOT.get(tcode), kind, r, limit) and isp_ok(isp, r)

                passed, unclear = rec.get('qualified'), kind == 'home' and rec.get('ok') and needs_review(rec, TARGET_TO_SLOT.get(tcode))
                if unclear and not ippure_up():
                    add_redraw_log(account, frm, loc['name'], '待复核', 'IPPure 现在查不了，先留着这条')
                    return False, Held('这条先留着：IPPure 现在查不了，下次检查再看'), None
                if check_acc(rec):
                    # 隔 10 秒再查一遍：还得合格，出口 IP 也不能变（防短时间内往机房或其他出口跳）
                    tell(account, job, f'第 {nth} 家 · 合格，再确认一遍')
                    pause(job, 10)
                    rec2 = _probe_account(account, cached=True)
                    pause(job, 0)
                    if rec2.get('client_id') and rec2['client_id'] != rec.get('client_id'):
                        raise Replaced
                    same_ip = bool(rec.get('ip') and rec2.get('ip') == rec['ip'])
                    if check_acc(rec2) and same_ip:
                        state['cooldown'].pop(account, None)
                        if kind == 'home':
                            remember_home(account)
                        add_redraw_log(account, frm, loc['name'], '合格', note + ' · 隔 10 秒再查，IP 没变' + (' · 接回原来那户' if back_home else ' · 以后先找这一户' if provider else ''))
                        got = f'比入口多 {rec2["added_ms"]}ms' if kind == 'fast' else f'风险分 {rec2.get("fraud")}'
                        return True, f'第 {nth} 次抽到了：{loc["name"]}（{got}）', None
                    rec = rec2
                    if rec.get('client_id'):
                        why_fail = '没查到出口' if not rec2.get('ip') else 'IP 就变了' if not same_ip else '再查不合格'
                        note += f' · 隔 10 秒{why_fail}'
                        if rec2.get('fraud') is not None:
                            note += f'（风险分 {rec2["fraud"]}）'
                if not rec.get('client_id'):        # 刚建好的从账号里消失了，不怪这一户
                    add_redraw_log(account, frm, loc['name'], '失败', note + ' · 账号里没有这条代理了，换下一家')
                    frm = loc['name']
                    continue
                if unclear:
                    note += ' · IPPure 查不出它的分' if rec.get('fraud') is None else ' · IPPure 的资料没查全'
                if second_of(rec)['bad']:
                    note += ' · ' + '、'.join(second_of(rec)['bad']) + ' 说是代理或机房'
                other_isp = bool(rec.get('ok')) and not isp_ok(isp, rec)
                if other_isp:
                    note += f' · 运营商不符（{rec.get("org") or "未知"}）'
                if provider:
                    # 只是运营商不对的，不影响没有指定运营商的其他账号
                    only_isp = other_isp and meets(TARGET_TO_SLOT.get(tcode), kind, rec, limit)
                    # 本身是合格家宽，只是不符合这个地区更严的要求，留给其他地区用
                    only_slot = kind == 'home' and meets('general', kind, rec) and not meets(TARGET_TO_SLOT.get(tcode), kind, rec)
                    mark_bad_home(provider, 'isp:' + isp if only_isp else 'slot:' + tcode if only_slot else kind, rec)
                elif (loc.get('provider_count') or 0) <= 5:
                    with db() as c:
                        c.execute('insert or replace into badloc values(?,?,?)',
                                  (('fast:' if kind == 'fast' else '') + loc['location_id'], time.time(), loc['name']))
                if passed or rec.get('qualified'):
                    reject(account, rec['client_id'])
                add_redraw_log(account, frm, loc['name'], '不合格', note + (f' · {rec["error"]}' if rec.get('error') else ''))
                frm = loc['name']
                pause(job, 1)
            if attempts >= REDRAW_MAX:
                break
        pause(job, 0)
        if not attempts:
            note = '现在这里没有能抽的，可能都不在线，过一阵再看'
            add_redraw_log(account, frm, '/'.join(targets), '无候选', note)
            return False, note, cool_down(account, 900, job)
        return False, f'这轮试了 {attempts} 家，没有合格的', cool_down(account, job=job)
    except Stopped:
        raise
    except Replaced:
        add_redraw_log(account, frm, loc['name'], '待复核', '账号里的代理在别处换过了，先留着')
        return False, Held('代理在别处被换掉了，先留着新的，下次检查再看'), None
    except Exception as e:
        add_redraw_log(account, '?', '?', '异常', type(e).__name__)
        return False, '中途出错了，歇一会儿再抽', cool_down(account, 60, job)


# ---------------- cycle ----------------
def clean_probe_cache():
    # 页面看最近两小时。多留到一天，并保留每个账号最后几次，停机后仍能判断连续断线。
    cutoff = iso(now() - timedelta(days=1))
    with db() as c:
        for row in c.execute('select distinct account from probes').fetchall():
            c.execute('''delete from probes where account=? and t<? and id<(
                select id from probes where account=? order by id desc limit 1 offset ?)''',
                      (row[0], cutoff, row[0], VAGUE_STREAK - 1))
        c.execute('delete from ipcache where t<?', (time.time() - 24 * 3600,))
        c.execute('delete from badloc where t<?', (time.time() - 12 * 3600,))


def probe_all(only=None):
    if only:
        # A manual single-node check must never suppress the next full sweep.
        return probe_account(only)
    with lock:
        if state['probe_running']:
            return
        state['probe_running'] = True
    try:
        accts = [a['account'] for a in all_accounts()]
        with ThreadPoolExecutor(max_workers=12) as ex:
            jobs = [ex.submit(probe_account, a) for a in accts]
            for job in jobs:
                try:
                    job.result()
                except Exception as e:
                    log('probe failed', type(e).__name__)
        state['last_probe'] = now()
        if time.monotonic() >= state.get('clean_after', 0):
            state['clean_after'] = time.monotonic() + 3600
            try:
                clean_probe_cache()
            except sqlite3.Error as e:
                log('清理巡检缓存失败', type(e).__name__)
        check_node_cert()
        check_komari()
        check_servers_health()
    finally:
        with lock:
            state['probe_running'] = False


def broken(account, rs):
    """确实该换了：一直没有代理、连着几次不通、连着两次不合格，或者一直查不出分。偶尔一次查不到不算。"""
    p = proxies_mem.get(account)
    if not p:
        # 连续确认是真的没有，不是接口没查到
        return len(rs) >= DOWN_STREAK and all(r['error'] == NO_PROXY for r in rs[:DOWN_STREAK])
    rs = current_samples(rs)
    if not rs or not rs[0]['client_id'] or rs[0]['client_id'] != p['client_id']:
        return False
    # Neither a failed lookup nor a reference score proves that an exit is bad.
    if len(rs) >= DOWN_STREAK and all(not r['ok'] and r.get('client_id') and not r['cf_challenge'] for r in rs[:DOWN_STREAK]):
        return True
    if account_kind(account) == 'fast':
        if len(rs) >= BAD_STREAK and all(
                r['ok'] and r['country'] and r['added_ms'] is not None and not r['qualified'] for r in rs[:BAD_STREAK]):
            return True
    elif len(rs) >= BAD_STREAK and all(
            r['ok'] and r['score_source'] == 'ippure' and valid_score(r['fraud'])
            and r['residential'] is not None and r['broadcast'] is not None
            and not r['qualified'] and not r['cf_challenge'] for r in rs[:BAD_STREAK]):
        return True
    elif len(rs) >= VAGUE_STREAK:
        # 断线和明确的机房结果交替出现时，两种连续次数都永远凑不齐。
        window = rs[:VAGUE_STREAK]
        live = [r for r in window if r['ok']]
        if (BAD_STREAK <= len(live) < len(window) and not any(r['cf_challenge'] for r in window)
                and all(not r['qualified'] and r['score_source'] == 'ippure'
                        and (r['residential'] == 0 or r['broadcast'] == 1) for r in live)):
            return True
    return len(rs) >= VAGUE_STREAK and all(r['ok'] and not r['qualified'] for r in rs[:VAGUE_STREAK])


def shaky(account):
    """刚出问题，还没到下结论的次数。"""
    if protected(account) or account in state['redrawing'] or account in parked():
        return False
    p, rs = proxies_mem.get(account), recent(account, DOWN_STREAK)
    if not p:
        odd = [r['error'] == NO_PROXY for r in rs]
    else:
        rs = current_samples(rs)
        odd = [r['client_id'] == p['client_id'] and not r['qualified'] for r in rs]
    return bool(odd) and odd[0] and not (len(odd) >= DOWN_STREAK and all(odd))


def entry_up(account):
    """UR 的入口连得上，才说明是这一户断了。入口也连不上，是这台机器的网或者入口的问题，换了也没用，别把好节点删了。"""
    p = proxies_mem.get(account)
    return not p or entry_rtt(p['server'], p['port']) is not None


def auto_redraw_pass():
    scoring, idle = None, parked()
    for a in all_accounts():
        if not setting('auto_redraw', True):
            return
        acct = a['account']
        guard = account_lock(acct)
        if not guard.acquire(blocking=False):
            continue
        try:
            if protected(acct) or acct in state['redrawing'] or acct in idle:
                continue
            rs = recent(acct, VAGUE_STREAK)
            if rs and rs[0]['qualified']:
                state['cooldown'].pop(acct, None)
            elif broken(acct, rs) and time.time() >= state['cooldown'].get(acct, (0, 0))[1] and (rs[0].get('ok') or entry_up(acct)):
                last = rs[0]
                # 低延迟也要靠评分网站查地区。单纯查不到地区，不能当成节点太慢或跑错地方。
                if account_kind(acct) == 'fast':
                    uncertain = (not last.get('country') and last.get('added_ms') is not None
                                 and last['added_ms'] <= FAST_KEEP_MS)
                else:
                    uncertain = needs_review(last, account_slot(acct))
                if last.get('ok') and uncertain:
                    if scoring is None:
                        scoring = scoring_steady()
                    if not scoring:
                        continue  # 评分服务本身不通，不把它算成这一户的问题
                try:
                    schedule_redraw(acct, '自动', 'auto')
                except ValueError:
                    continue  # 这一条刚被用户接手，其余账号照常巡检
        finally:
            guard.release()


def redraw_worker(stop=None):
    # A single pending pass is sufficient; never replay a backlog of stale decisions.
    while True:
        redraw_due.wait()
        redraw_due.clear()
        if stop and stop.is_set():
            return
        try:
            auto_redraw_pass()
            for _ in range(DOWN_STREAK - 1):       # 刚断的隔 45 秒再查，真断了马上换，不用等满三轮巡检
                again = [a['account'] for a in all_accounts() if shaky(a['account'])] if setting('auto_redraw', True) else []
                if not again:
                    break
                time.sleep(45)
                with ThreadPoolExecutor(max_workers=8) as ex:
                    list(ex.map(probe_account, again))
                auto_redraw_pass()
        except Exception as e:
            log('redraw worker error', type(e).__name__)


def scheduler():
    deadline = time.monotonic()
    while True:
        deadline += PROBE_INTERVAL
        state['next_probe'] = now() + timedelta(seconds=PROBE_INTERVAL)
        try:
            probe_all()
            redraw_due.set()
            threading.Thread(target=fresh_sites, daemon=True).start()
            check_update()
            try:
                notify_pass()
            except Exception as e:
                log('通知发送失败', str(e) if isinstance(e, NotifyError) else type(e).__name__)
        except Exception as e:
            log('cycle error', type(e).__name__)
        remaining = deadline - time.monotonic()
        if remaining < 0:
            deadline = time.monotonic()
        else:
            time.sleep(remaining)


# ---------------- update ----------------
def check_update():
    """每天看一次 GitHub 上的正式版号。只读公开页面，不发送任何本机信息。"""
    if not setting('update_check', True) or time.time() < state.get('update_next', 0):
        return
    state['update_next'] = time.time() + 3600
    req = urllib.request.Request(f'https://github.com/{REPO}/releases/latest', method='HEAD', headers={'User-Agent': 'urnode/1'})
    try:
        _open_http(req, timeout=12, redirect=False).close()
    except urllib.error.HTTPError as e:
        found = re.search(r'/releases/tag/v(\d+\.\d+\.\d+)$', e.headers.get('Location') or '')
        if found:
            state.update(latest=found[1], update_next=time.time() + 86400)
    except (OSError, HTTPException, ValueError):
        pass


def new_version():
    latest = state.get('latest')
    newer = latest and [int(x) for x in latest.split('.')] > [int(x) for x in VERSION.split('-')[0].split('.')]
    return latest if newer and setting('update_check', True) else None


# ---------------- notify ----------------
NOTIFY_DOWN_S = 600       # 连续这么久不可用才通知，避免短暂抖动刷屏


class NotifyError(ValueError):
    """User-safe message. Never include the token or URL."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def notify_http(url, body=None):
    req = urllib.request.Request(url, data=json.dumps(body, ensure_ascii=False).encode() if body is not None else None,
                                 headers={'Content-Type': 'application/json; charset=utf-8', 'User-Agent': 'urnode/1'})
    try:
        with _open_http(req, timeout=12, redirect=False) as r:
            return r.read(200_000)
    except urllib.error.HTTPError as e:
        raise NotifyError(f'通知服务拒绝了请求（HTTP {e.code}），请检查填写的内容') from None
    except (OSError, HTTPException, ValueError):
        raise NotifyError('连不上通知服务，请检查地址，或换一种通知方式') from None


def parse_notify(kind, value):
    value = value.strip() if isinstance(value, str) else ''
    if kind == 'telegram':
        if not re.fullmatch(r'[0-9]{5,15}:[A-Za-z0-9_-]{30,60}', value):
            raise NotifyError('Bot Token 格式不对，应该像 123456:ABC…')
        try:
            updates = json.loads(notify_http(f'https://api.telegram.org/bot{value}/getUpdates'))['result']
            chats = [m['chat']['id'] for u in updates for m in (u.get('message'),) if m and m['chat']['type'] == 'private']
        except (ValueError, KeyError, TypeError) as e:
            if isinstance(e, NotifyError):
                raise
            raise NotifyError('Telegram 返回的内容无法识别') from None
        if not chats:
            raise NotifyError('先在 Telegram 里给你的机器人发一条消息，再点保存')
        return {'kind': kind, 'token': value, 'chat': chats[-1]}
    if kind not in ('bark', 'ntfy'):
        raise NotifyError('未知通知方式')
    if kind == 'ntfy' and re.fullmatch(r'[A-Za-z0-9_-]{8,64}', value):
        value = 'https://ntfy.sh/' + value
    u = urllib.parse.urlsplit(value)
    path = [x for x in u.path.split('/') if x]
    if (u.scheme != 'https' or not u.hostname or u.username or u.query or u.fragment or not path
            or not re.fullmatch(r'[!-~]+', value)):
        raise NotifyError('请粘贴 App 里的 https 地址' if kind == 'bark' else '请填主题名（至少 8 位字母数字）或 https 地址')
    # Bark 复制出来的地址常带示例正文，只保留 Key；ntfy 只认单段主题
    return {'kind': kind, 'server': f'https://{u.netloc}', 'key': path[0]}


def notify_send(conf, text):
    if conf['kind'] == 'telegram':
        reply = notify_http(f'https://api.telegram.org/bot{conf["token"]}/sendMessage', {'chat_id': conf['chat'], 'text': 'URNode\n' + text})
    elif conf['kind'] == 'bark':
        reply = notify_http(conf['server'] + '/push', {'device_key': conf['key'], 'title': 'URNode', 'body': text, 'group': 'URNode'})
    else:
        reply = notify_http(conf['server'], {'topic': conf['key'], 'title': 'URNode', 'message': text})
    # 有的服务即使发送失败也回 HTTP 200。未确认就不记成已通知，下次巡检再试。
    try:
        data = json.loads(reply)
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict) or not (
            conf['kind'] == 'telegram' and data.get('ok') is True
            or conf['kind'] == 'bark' and data.get('code') == 200
            or conf['kind'] == 'ntfy' and data.get('event') == 'message'):
        raise NotifyError('通知服务没确认收到。请检查通知设置，再点保存试一次')


def node_health():
    """account -> (可用, 说明)。说明不含 IP 和凭据，因为会发给第三方通知服务。"""
    out, idle = {}, parked()
    for a in all_accounts():
        acct = a['account']
        if acct in idle:
            continue
        with lock:
            p = proxies_mem.get(acct) or {}
            pending = acct in state['redrawing']
        rs = live_samples(acct, p)
        ok = bool(p and rs and not pending and rs[0]['client_id'] == p.get('client_id') and judge(acct, rs)[0] == 'ok')
        where = ' · '.join(x for x in ((rs[0].get('city'), rs[0].get('org')) if ok else ()) if x)
        out[acct] = ok, SLOT_SHORT.get(a['slot'], a['slot']) + (f'（{where}）' if where else '')
    return out


def notify_pass(at=None):
    conf = setting('notify')
    if not conf:
        return
    at, old, new, lines = at or time.time(), setting('notify_state', {}), {}, []
    for acct, (ok, where) in node_health().items():
        s = dict(old[acct]) if acct in old else {'since': at, 'new': True}
        if ok:
            if s.get('told'):
                lines.append(f'✅ {acct} 恢复了，{where}')
            elif s.get('new'):
                lines.append(f'✅ {acct} 抽到了，{where}')
            s = {}
        else:
            s.setdefault('since', at)
            if not s.get('told') and at - s['since'] >= NOTIFY_DOWN_S:
                auto = '正在自动重抽' if setting('auto_redraw', True) and not protected(acct) else '不会自动重抽，请到控制台处理'
                lines.append(f'⚠️ {acct} {"还没抽到合格的" if s.get("new") else "不可用"}（{where}）已超过 {NOTIFY_DOWN_S // 60} 分钟，{auto}')
                s['told'] = True
        new[acct] = s
    version = new_version()
    fresh = version and setting('update_told') != version
    if fresh:
        lines.append(f'🆕 URNode {version} 发布了，更新方法见 https://github.com/{REPO}/releases/latest')
    if lines:
        notify_send(conf, '\n'.join(lines))   # 发送失败时不保存状态，下一轮再试
    if fresh:
        set_setting('update_told', version)
    if new != old:
        set_setting('notify_state', new)


def save_notify(kind, value):
    conf = parse_notify(kind, value)
    notify_send(conf, '通知已开启。节点连续 10 分钟不可用、恢复或新抽到时会告诉你。')
    set_setting('notify_state', {a: {} if ok else {'since': time.time()} for a, (ok, _) in node_health().items()})
    set_setting('notify', conf)


# ---------------- views ----------------
def event_log(full=False):
    with db() as c:
        sql = 'select * from redraw_log order by id desc' + ('' if full else ' limit 60')
        return [{'t': r['t'], 'account': r['account'], 'from': r['frm'], 'to': r['too'],
                 'result': r['result'], 'note': r['note']} for r in c.execute(sql)]


def odds(slot, kind):
    """这个地区平均几家出一条、一条要多久，按公开的实测数据算；样本太少就不说。"""
    m = MEASURED.get(slot)
    draws, hits, sec = (m[0], m[1], m[2]) if m and kind == 'home' else (m[3], m[4], 0) if m else (0, 0, 0)
    return {'per': round(draws / hits, 1), 'avg_s': sec or None} if hits >= 3 else {}


def sites_view(got, p, ip):
    """换了一条，或者出口 IP 变了，以前测的就不算了。"""
    if not got or got['client_id'] != p.get('client_id') or got.get('ip') != ip:
        return None
    return {'t': iso(datetime.fromtimestamp(got['t'], timezone.utc)), 'mbps': got['mbps'], 'list': got['sites']}


def build_state():
    shareable = shareable_slots()
    pinned = pinned_set()
    verified = {r['ip']: r for r in verified_ips()}
    homes = active_homes()
    cool, checks, idle = dict(state['cooldown']), site_results(), parked()
    nodes = []
    for a in all_accounts():
        acct = a['account']
        slot = a.get('slot', 'general')
        with lock:
            p = proxies_mem.get(acct) or {}
            pending = acct in state['redrawing']
            prog = state['progress'].get(acct)
            hunt_ = state['round'].get(acct) if pending else None
            if hunt_ and hunt_.get('job') is not state['jobs'].get(acct):
                hunt_ = None  # 新任务还在等账号锁，旧任务的进度不能算给它
        rs = [] if acct in idle else live_samples(acct, p)
        st, reason, streak = judge(acct, rs)
        if not p or (rs and rs[0]['client_id'] != p.get('client_id')):
            st, reason = 'unknown', '刚换的，等着检查' if p else '还没有节点'
        if pending:
            st = 'probing'
            reason = prog or '正在抽…'
        last = rs[0] if rs else None
        lastok = next((r for r in rs if r['ok']), None)
        stats = stability_stats(rs)
        if not last and st != 'probing':
            st, reason = 'unknown', '最近没查过'
        exit_, box = None, state['rounds'].get(acct)
        if last:
            src = last if last['ok'] else (lastok or last)
            exit_ = {
                'ip': src.get('ip'), 'country': src.get('country'), 'region': src.get('region'),
                'city': src.get('city'), 'asn': src.get('asn'), 'org': src.get('org'), 'isp': brand(src.get('org')),
                'score_source': src['score_source'], 'proxycheck_risk': src['proxycheck_risk'],
                'cf_challenge': bool(src['cf_challenge']),
                'fraudScore': src['fraud'] if src['score_source'] in VERIFIED_SOURCES else None,
                'verification': verified.get(src.get('ip')),
                'isResidential': bool(src['residential']) if src['residential'] is not None else None,
                'isBroadcast': bool(src['broadcast']) if src['broadcast'] is not None else None,
                'timezone': src.get('timezone'),
                'distance_km': src.get('distance_km'), 'east_ready': st == 'ok' and strict_east(last),
                'checked_at': src['t'], 'error': last.get('error'), 'second': second_of(src),
            }
        hist = [{'t': r['t'], 'ip': r['ip'], 'fraudScore': r['fraud'] if r['score_source'] in VERIFIED_SOURCES else None,
                 'cold_ms': r['cold_ms'], 'warm_ms': r['warm_ms'],
                 'isResidential': bool(r['residential']) if r['residential'] is not None else None,
                 'latency_ms': r['latency'], 'ok': bool(r['ok'])} for r in reversed(rs)]
        nodes.append({
            'account': acct, 'email': a.get('email', ''), 'slot': slot, 'kind': account_kind(acct), 'isp': account_isp(acct),
            'slot_label': SLOT_SHORT.get(slot, slot) + '低延迟' if account_kind(acct) == 'fast' else SLOT_LABEL.get(slot, slot),
            'added_ms': (last or {}).get('added_ms'),
            'retry_at': iso(datetime.fromtimestamp(cool[acct][1], timezone.utc)) if cool.get(acct, (0, 0))[1] > time.time() else None,
            'locked': acct in LOCKED, 'pinned': acct in pinned, 'fixed_home': acct in homes,
            'shareable': acct in shareable,
            'location_name': p.get('location_name') or (last or {}).get('location_name'),
            'proxy_host': p.get('host'), 'port': p.get('port'),
            'status': st, 'qualified': st == 'ok', 'online': bool(last and last['ok'] and not pending),
            'east_ready': st == 'ok' and slot == 'east' and account_kind(acct) == 'home' and strict_east(last),
            'warm_ms': (last or {}).get('warm_ms'), 'cold_ms': (last or {}).get('cold_ms'),
            'score_source': (last or {}).get('score_source', 'unknown'),
            'cf_challenge': bool((last or {}).get('cf_challenge')), 'has_proxy': bool(p),
            'stability_pct': stats['same_ip_pct'], **stats,
            'reason': reason, 'redraw_progress': prog, 'key_bad': acct in state['key_bad'], 'same_as': idle.get(acct),
            'hunt': hunt_ and dict(sec=round(time.time() - hunt_['t']), why=[d['why'] for d in list(hunt_['draws'])], **odds(slot, account_kind(acct))),
            'sites': sites_view(checks.get(acct), p, (lastok or {}).get('ip')),
            'sites_old': (checks.get(acct) or {}).get('client_id') == p.get('client_id', ''),       # 测过，但不一定是现在这个 IP
            'last_round': box and {'ok': box['ok'], 'sec': box['sec'], 'why': [d['why'] for d in box['draws']]},
            'latency_ms': (last or {}).get('latency'), 'fail_streak': streak, 'exit': exit_, 'history': hist,
        })
    logs = event_log()
    komari_url = (setting('komari_url', DEFAULT_KOMARI_URL) or DEFAULT_KOMARI_URL).strip()
    health = dict(state.get('server_health') or {})
    servers = [dict(s, **({'health': health[s['id']]} if s['id'] in health else {})) for s in get_servers()]
    infra = {
        'node_cert': state['node_cert'],
        'host': host_telemetry(),
        'komari': {
            'url': komari_url,
            'online': state['komari']['online'],
            'latency_ms': state['komari']['latency_ms'],
            'checked_at': state['komari']['checked_at'],
            'note': '可选：填写你自己的 Komari 监控面板地址',
        },
        'servers': servers,
    }
    return {
        'version': VERSION, 'update': new_version(), 'setup_error': state.get('setup_error'),
        'setup_busy': bool(state.get('setup_busy')),
        'generated_at': iso(now()),
        'probe_running': state['probe_running'],
        'last_probe_at': iso(state['last_probe']),
        'next_probe_at': iso(state['next_probe']),
        'rules': {
            'fraud_max': FRAUD_MAX, 'east_fraud_max': EAST_FRAUD_MAX, 'east_max_km': EAST_MAX_KM,
            'require_residential': True, 'min_california': MIN_CA, 'min_east': 3,
            'redraw_max_per_round': REDRAW_MAX, 'auto_redraw': setting('auto_redraw', True),
            'probe_interval_s': PROBE_INTERVAL, 'block_udp': setting('block_udp', True),
            'use_header_auth': setting('use_header_auth', False),
            'second_check': setting('second_check', True), 'update_check': setting('update_check', True),
            'notify': (setting('notify') or {}).get('kind'),
            'site_check': SITE_CHECK,
            **({'share': setting('share_stats')} if SHARE_URL else {}),     # null 是还没问过
            'custom_rules': get_custom_rules(),
        },
        'california_count': len({n['exit']['ip'] for n in nodes if n['qualified'] and n['slot'] == 'ca' and n['kind'] == 'home'
                                 and n['exit'] and n['exit']['region'] == 'California'}),
        'east_count': len({n['exit']['ip'] for n in nodes if n['qualified'] and n['east_ready']}),
        'reference': REFERENCE,
        'skipped': SKIPPED,
        'nodes': nodes,
        'redraw_log': logs,
        'infra': infra,
        'relay': {
            'configured': bool(load_relays()),
            'nodes': [{'name': r['name'], 'type': r['type'], 'server': r['server'], 'port': r['port']} for r in load_relays()],
            'airport': urllib.parse.urlsplit(setting('airport') or '').hostname,
        },
        'list_taken': iso(datetime.fromtimestamp(state['list_taken'], timezone.utc)) if state['list_taken'] else None,
        # 有家宽，后来才加了低延迟：手机上还没有「低延迟」这一组，要更新一次订阅。只有低延迟的不用，默认就走它
        'sub_outdated': setting('sub_fast') is False and len(kinds_in_use()) > 1,
    }


# ---------------- subscriptions ----------------
# 这些地区的出口用不了主流 AI 服务，不进 AI 分组
AI_UNSUPPORTED = {'hk', 'mo', 'ru', 'by', 'ir'}
DOMESTIC_DIRECT_PROCESSES = (
    'douyin.exe', 'douyin_tray.exe', 'Douyin.exe', 'WeChat.exe', 'Weixin.exe', 'QQ.exe',
    'baidunetdisk.exe', 'Thunder.exe', 'CloudMusic.exe', 'QQMusic.exe', 'DingTalk.exe', 'Feishu.exe',
)
DOMESTIC_DIRECT_DOMAINS = (
    'cn',
    'douyin.com', 'douyincdn.com', 'douyinpic.com', 'douyinvod.com', 'douyinstatic.com',
    'bytedance.com', 'byteimg.com', 'bytetos.com', 'bytegoofy.com', 'ibytedtos.com',
    'snssdk.com', 'pstatp.com', 'zjcdn.com', 'toutiao.com', 'amemv.com', 'ixigua.com',
    'qq.com', 'weixin.qq.com', 'qpic.cn', 'gtimg.cn', 'myqcloud.com',
    'bilibili.com', 'bilivideo.com', 'hdslb.com', 'biliapi.net',
    'taobao.com', 'alicdn.com', 'alipay.com', 'jd.com', 'baidu.com', 'bdstatic.com', 'baidupcs.com',
    '163.com', '126.net', 'kugou.com', 'iqiyi.com', 'youku.com', 'mgtv.com',
    'xiaohongshu.com', 'xhscdn.com', 'weibo.com', 'sinaimg.cn', 'zhihu.com', 'zhimg.com',
    'pinduoduo.com', 'yangkeduo.com', 'meituan.com', 'dianping.com', 'amap.com', 'autonavi.com',
    'aliyundrive.com', 'alipan.com', 'xunlei.com', 'mihoyo.com', 'steamcontent.com', 'steamserver.net',
    'dingtalk.com', 'miui.com', 'xiaomi.com', 'hicloud.com', 'heytapdownload.com',
    'windowsupdate.com', 'msftconnecttest.com', 'msftncsi.com', 'cdn-apple.com', 'mzstatic.com',
)
AI_DOMAINS = {
    'AI': ('chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com', 'sora.com',
           'claude.ai', 'claude.com', 'anthropic.com', 'claudeusercontent.com',
           'gemini.google.com', 'aistudio.google.com', 'generativelanguage.googleapis.com',
           'googleapis.com', 'accounts.google.com', 'labs.google'),
}
CUSTOM_RULE_TARGETS = ('AI', '美东', 'DIRECT')
_DOMAIN_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')


def normalize_domain(raw):
    if not isinstance(raw, str):
        raise ValueError('域名格式无效')
    s = raw.strip().lower()
    s = re.sub(r'^https?://', '', s)
    s = s.split('/', 1)[0].split('?', 1)[0].split(':', 1)[0]
    s = s.lstrip('*.').rstrip('.')
    if not s or len(s) > 253 or not _DOMAIN_RE.fullmatch(s):
        raise ValueError('域名格式无效，请输入例如 example.com')
    return s


def get_custom_rules():
    raw = setting('custom_rules', [])
    if not isinstance(raw, list):
        return []
    out, seen = [], set()
    for item in raw:
        if not isinstance(item, dict):
            continue
        t = item.get('target')
        if t not in CUSTOM_RULE_TARGETS:
            continue
        try:
            d = normalize_domain(item.get('domain'))
        except ValueError:
            continue
        if d in seen:
            continue
        seen.add(d)
        out.append({'domain': d, 'target': t})
    return out[:100]


def ur_node(name, p, west=False, header_auth=None):
    if header_auth is None:
        header_auth = setting('use_header_auth', False)
    node = {'name': name, 'type': 'http', 'server': p['server'], 'port': int(p['port']),
            'tls': True, 'udp': False, 'skip-cert-verify': False}
    token = p.get('auth_token')
    if header_auth and p.get('host') and token:
        node['server'] = p['host']
        node['headers'] = {'Proxy-Authorization': 'Bearer ' + token}
    if west:
        node['dialer-proxy'] = '前置中转'
    return node


CHECK_URL = 'https://www.gstatic.com/generate_204'


def group(name, members, kind='select'):
    g = {'name': name, 'type': kind, 'proxies': members or ['REJECT']}
    if kind != 'select':
        g.update({'url': CHECK_URL, 'interval': 600,
                  'timeout': 5000, 'lazy': True, 'expected-status': 204})
        if kind == 'url-test':
            g['tolerance'] = 100
    return g


def unique_variants(items):
    seen, names = set(), []
    for x in items:
        if x['ip'] and x['ip'] in seen:
            continue
        if x['ip']:
            seen.add(x['ip'])
        # 直连 -D 在前：2026-12-22 家用宽带实测，中转 -W 慢 60 到 85 ms。直连被挡时仍会自动换到 -W
        names.extend(x['names'])
    return names


def variants(items):
    return [name for x in items for name in x['names']]


def node_name(acct, slot, kind='home', idx=None):
    """只跟地区、类型和账号走：换了一条名字也不变，在 App 里手选过的才不会丢。idx 是给朋友看的编号，不露账号名。"""
    tail = f' {acct}' if idx is None else f' #{idx}' if idx else ''
    return (('★ ' if acct in LOCKED else '') + ('不限地区' if slot == 'general' else SLOT_SHORT[slot])
            + ('·低延迟' if kind == 'fast' else '·家宽') + tail)


def remember_home(account):
    """这个账号抽到过合格家宽。单独记下来，跟着备份走：检测历史清掉了，家宽断了也还是宁可断开，不悄悄换到机房。"""
    with lock:
        seen = setting('home_seen', [])
        if account not in seen:
            set_setting('home_seen', sorted([*seen, account]))


def home_rule_without(account):
    """这个账号要移除，或者改抽低延迟了。本人的订阅用过家宽，又还有别的号在抽家宽，就接着算用过（记一个 *），免得手机悄悄换到机房。"""
    seen, left = set(setting('home_seen', [])) - {'*'}, home_accounts() - {account}
    return sorted(seen | {'*'} if had_home() and left and not left & seen else seen)


def home_accounts():
    return {a['account'] for a in all_accounts() if account_kind(a['account']) == 'home'}


def had_home():
    """本人的订阅用过家宽没有：现在的家宽账号里有哪个抽到过，或者抽到过的那个已经不在了。"""
    seen, homes = set(setting('home_seen', [])), home_accounts()
    return bool(homes and ('*' in seen or homes & seen))


DEAD_NODE = {'type': 'http', 'server': '127.0.0.1', 'port': 9}      # 占位：一连就被拒
EMPTY_NODE = dict(DEAD_NODE, name='暂时没有能用的节点')


def owner_items(every=False, *, portable=False):
    """每个账号一项。every=True 连正在抽、还没抽到的也列出来，手选过它的人不会被悄悄换到别的国家。"""
    relays = not portable and bool(load_relays() or every and setting('airport'))       # 机场的节点只有会自己取名单的 App 才拿得到
    pinned, items = pinned_set(), []
    header_auth = not portable and setting('use_header_auth', False)
    with lock:
        active = dict(proxies_mem)
        busy = set(state['redrawing'])
    for a in all_accounts():
        acct, slot = a['account'], a['slot']
        p = None if acct in busy else active.get(acct)
        rs = live_samples(acct, p) if p else []
        good, last = usable(acct, p, rs)
        if elsewhere(acct, last):
            p, rs = None, []
        if not p and not every:
            continue
        stats = stability_stats(rs)
        offline = not p or stats['availability_pct'] == 0 or (
            len(rs) >= DOWN_STREAK and all(not r['ok'] for r in rs[:DOWN_STREAK]))
        fast = account_kind(acct) == 'fast'
        qualified = good and not offline
        name = node_name(acct, slot, 'fast' if fast else 'home') + ('' if every or not offline else ' [离线]')
        ways = ((' 直连', False), (' 中转', True)) if relays else (('', False),)
        nodes = [ur_node(name + tail, p, west=west, header_auth=header_auth) if p else dict(DEAD_NODE, name=name + tail)
                 for tail, west in ways]
        items.append(dict(nodes=nodes, names=[n['name'] for n in nodes], spot=spot(name, p, fast), slot=slot, ip=last.get('ip'), qualified=qualified,
                          tag=hashlib.sha256(p['client_id'].encode()).hexdigest()[:4] if p else None,
                          east=slot == 'east' and not fast and qualified and strict_east(last),
                          fast=fast, offline=offline, online=bool(rs and rs[0]['ok']),
                          retained=acct in LOCKED or acct in pinned, locked=acct in LOCKED,
                          changes=stats['ip_changes'], fraud=last.get('fraud') if qualified else 101,
                          dist=last.get('distance_km') if last.get('distance_km') is not None else 99999,
                          latency=stats['warm_p95_ms'] or stats['warm_p50_ms'] or last.get('latency') or 99999))
    return items


def ai_slots(kind='home'):
    """AI 自动选只在一个国家里换，免得登录着的账号突然跨国。看加了哪些账号，不看此刻谁通：
    有美国就是美国，然后是美东、台湾，再没有就是第一个能用 AI 的地区。"""
    slots = [a['slot'] for a in all_accounts() if account_kind(a['account']) == kind]
    for want in (('us', 'ca'), ('east',), ('tw',)):
        if set(want) & set(slots):
            return want
    return tuple(s for s in slots if s not in AI_UNSUPPORTED)[:1]


def relay_nodes(used):
    out, used = [], set(used) | {'前置中转', '控制台', EMPTY_NODE['name'], 'DIRECT', 'REJECT', 'GLOBAL', 'PASS'}
    for relay in load_relays():
        name = relay['name'] or '美西中转'
        while name in used:
            name = '中转-' + name
        used.add(name)
        out.append(dict(relay, name=name))
    return out


def speed_rank(x):
    return x['latency'], x['changes'], x['fraud'], x['names'][0]


def prefer_home(homes, fast, usable):
    """用过家宽的人，家宽全挂时宁可断开，也不让登录中的账号悄悄换到机房 IP；要临时用，自己手选「低延迟」。
    只抽过低延迟节点时，让默认分组直接可用，否则所有流量都会被拒绝。"""
    return homes + ['低延迟'] if usable or had_home() else ['低延迟'] + homes if fast else homes


def owner_profile(portable=False):
    items = owner_items(portable=portable)
    if portable:  # 有的 App 只看最外层的 proxies，自动组拦不住它选错节点
        items = owner_auto(items)
    nodes = [n for x in items for n in x['nodes']]
    east = sorted((x for x in items if x['slot'] == 'east' and not x['fast'] and (x['east'] or x['retained'])),
                  key=lambda x: (x['offline'], not x['online'], not x['locked'], not x['east'],
                                 x['changes'], x['dist'], x['fraud']))
    eligible = [x for x in east if not x['offline']]
    manual = variants(eligible)
    manual += ['美东自动热备', 'REJECT'] if eligible else ['REJECT', '美东自动热备']
    manual += variants(x for x in east if x['offline'])
    general = sorted((x for x in items if x['qualified'] and not x['fast']), key=speed_rank)
    fast = sorted((x for x in items if x['qualified'] and x['fast']), key=speed_rank)
    general_fast = [x for x in general if x['latency'] <= 1200] or general
    general_non_hk = [x for x in general_fast if x['slot'] != 'hk'] or general_fast
    kind = 'home' if general or had_home() else 'fast'
    country = ai_slots(kind)
    ai_items = [x for x in (general if kind == 'home' else fast) if x['slot'] in country]
    ai = ['AI自动选'] + variants(ai_items + [x for x in general if x['slot'] not in (*country, *AI_UNSUPPORTED)])
    home = ['家宽自动'] + variants(x for x in items if not x['fast'])
    if fast:
        home, ai = prefer_home(home, fast, general), ai + ['低延迟']
    groups = [
        group('AI', ai + ['REJECT']),
        group('AI自动选', unique_variants(ai_items), 'url-test'),
        group('家宽', home + ['REJECT']),
        group('家宽自动', unique_variants(general_non_hk), 'url-test'),
    ]
    if wants_east():
        groups[:0] = [group('美东', manual), group('美东自动热备', unique_variants(x for x in east if x['east']), 'fallback')]
    if any(x['fast'] for x in items):
        groups.append(group('低延迟', ['低延迟自动'] + variants(x for x in items if x['fast']) + ['REJECT']))
        groups.append(group('低延迟自动', unique_variants(fast), 'url-test'))
    relays = [] if portable else relay_nodes(x['name'] for x in nodes + groups)
    if any('dialer-proxy' in n for n in nodes):
        groups.append(group('前置中转', [n['name'] for n in relays] + ['DIRECT']))
    return nodes + relays, groups


def wants_east():
    return any(a['slot'] == 'east' for a in all_accounts()) or any(r['target'] == '美东' for r in get_custom_rules())


# ---- 节点名单：Clash 这一类 App 每隔几分钟自己来取一次，换了节点不用重新导入 ----
LIST_NAME, LIST_EVERY = '节点', 180
AIRPORT_NOTES = '(?i)剩余|到期|流量|套餐|重置|官网|网址|续费|群|expire|traffic|reset|https?://'      # 机场拿来写通知的假节点
MANUAL = '[^~]*$'      # 名单里每条节点写两遍：原名给手选用，带「 ~编号」的给自动组用


def with_auto(nodes, tag):
    """自动组里的名字换一条就得变。名字不变的话，Clash 核心会一直抓着旧的那条不放（v1.19 实测）。"""
    return [dict(n, name=f'{n["name"]} ~{tag}') for n in nodes]


def owner_list():
    """编号后面的字母是它归哪几个自动组：H 平时上网，A 给 AI，F 低延迟，E 美东。
    由控制台来分，所以换了地区或类型，手机上的配置不用动，等它来取名单就行。"""
    items = owner_items(every=True)
    good = sorted((x for x in items if x['qualified'] and (x['slot'] != 'east' or x['east'] or x['fast'])), key=speed_rank)
    homes, fast, marks = [x for x in good if not x['fast']], [x for x in good if x['fast']], collections.defaultdict(str)
    # 用过家宽的人，家宽全断了宁可断开，也不悄悄换到机房。只抽低延迟的，平时上网就用低延迟
    kind = 'home' if homes or had_home() else 'fast'
    main, ai = homes if kind == 'home' else fast, ai_slots(kind)
    for mark, members in (('H', [x for x in main if x['slot'] != 'hk'] or main), ('A', [x for x in main if x['slot'] in ai]),
                          ('F', fast), ('E', [x for x in homes if x['east']])):
        seen = set()
        for x in members:
            if not x['ip'] or x['ip'] not in seen:      # 两个账号碰巧是同一个出口，一组里只留一条
                seen.add(x['ip'])
                marks[x['names'][0]] += mark
    out = [n for x in items for n in x['nodes']]
    for x in good:
        if marks[x['names'][0]]:
            out += with_auto(x['nodes'], x['tag'] + marks[x['names'][0]])
    return out or [dict(DEAD_NODE, name='还没有节点')]


def listed(name, pattern, first=(), kind='select'):
    """成员从名单里按名字挑的组。一定要有垫底的：名单里一条都没有时是断开，不会漏成直连。
    自动组不能用 REJECT 垫底：App 刚打开、还没测完时会先选中它，10 秒内都上不了网；一连就被拒的占位节点会让它马上重选。"""
    g = group(name, [*first, 'REJECT'] if kind == 'select' else [EMPTY_NODE['name']], kind)
    g.update(use=[LIST_NAME], filter=pattern)
    if kind != 'select':
        g['hidden'] = True
    return g


def kinds_in_use():
    return {account_kind(a['account']) for a in all_accounts()}


def owner_live_groups():
    more = ['低延迟'] if any(account_kind(a['account']) == 'fast' for a in all_accounts()) else []
    groups = [
        listed('AI', '^(★ )?(?!(%s)·).*·家宽' % '|'.join(SLOT_SHORT[s] for s in sorted(AI_UNSUPPORTED)) + MANUAL, ['AI自动选', *more]),
        listed('AI自动选', ' ~.*A', kind='url-test'),
        listed('家宽', '·家宽' + MANUAL, ['家宽自动', *more]),
        listed('家宽自动', ' ~.*H', kind='url-test'),
    ]
    if wants_east():
        groups[:0] = [listed('美东', '^(★ )?美东·家宽' + MANUAL, ['美东自动热备']), listed('美东自动热备', ' ~.*E', kind='fallback')]
    if more:
        groups += [listed('低延迟', '·低延迟' + MANUAL, ['低延迟自动']), listed('低延迟自动', ' ~.*F', kind='url-test')]
    return groups


def script_nodes(region='', kind='', every=False):
    """给自己的程序用的节点清单，默认只给现在能用的。proxy 整串就是凭据，等同密码。"""
    out = []
    with lock:
        active, busy = dict(proxies_mem), set(state['redrawing'])
    checks = site_results()
    for a in all_accounts():
        acct, slot, p = a['account'], a['slot'], active.get(a['account'])
        if not p or (kind and kind != account_kind(acct)) or (region and region not in (slot, 'us' if slot in ('east', 'ca') else slot)):
            continue
        rs = live_samples(acct, p)
        good, last = usable(acct, p, rs)
        ok, last = good and acct not in busy, last or (rs or [{}])[0]
        if ok or every:
            home, seen = last.get('residential'), sites_view(checks.get(acct), p, last.get('ip')) or {}
            out.append({'name': acct, 'region': slot, 'kind': account_kind(acct), 'ok': ok, 'ip': last.get('ip'),
                        'shaky': ok and not rs[0]['ok'],
                        'country': last.get('country_code'), 'city': last.get('city'), 'isp': last.get('org'),
                        'residential': None if home is None else bool(home), 'risk': last.get('fraud'),
                        'latency_ms': last.get('warm_ms'), 'mbps': seen.get('mbps'),
                        'sites': {x['name']: x['ok'] for x in seen.get('list', ())}, 'checked_at': last.get('t'), 'proxy': p['url']})
    # 刚断了一次、还没下结论的排在后面，但不藏起来
    out.sort(key=lambda n: (not n['ok'], n['shaky'], n['latency_ms'] or 99999))
    return [{k: v for k, v in n.items() if k != 'shaky'} for n in out]


# ---------------- 给别的 App 用的格式 ----------------
# 节点就是套了一层 TLS 的 HTTP 代理。凭据在服务器名字里，没有另外的用户名和密码，所以支持 HTTPS 代理的 App 都能用。
def spot(name, p, fast):
    return dict(name=name, server=p['server'], port=int(p['port']), kind='fast' if fast else 'home') if p else None


def owner_auto(items):
    good = [x for x in items if x['qualified']]
    homes = [x for x in good if not x['fast']]
    return homes if homes or had_home() else good


def owner_spots():
    """(能用的每一条, 可以自动用的那几条)。用过家宽的，自动用的里面没有低延迟：那些可能是机房，要用得自己填。"""
    good = sorted((x for x in owner_items() if x['qualified']), key=speed_rank)
    return [x['spot'] for x in good], [x['spot'] for x in owner_auto(good)]


def friend_spots(accounts, numbering=None):
    items = [x for x in friend_items(accounts, numbering) if x['good']]
    return [x['spot'] for x in items], [x['spot'] for x in friend_auto(items, accounts)]


def surge_lines(spots):
    """Surge 和 Loon 的写法一样：名字 = https, 服务器, 端口。名字里的 # 会被当成注释，去掉。"""
    return ''.join(f"{x['name'].replace('#', '')} = https, {x['server']}, {x['port']}\n" for x in spots)


def quanx_lines(spots):
    return ''.join(f"http={x['server']}:{x['port']}, over-tls=true, tls-host={x['server']}, tls-verification=true, "
                   f"fast-open=false, udp-relay=false, tag={x['name'].replace('#', '')}\n" for x in spots)


def singbox_json(spots, direct=()):
    """sing-box 1.12 起的写法。.cn 和内网直连，别的都走节点；节点不支持 UDP，直接拒掉，网页会自己改用 TCP。"""
    names, near = [x['name'] for x in spots], ['cn', *direct]
    return json.dumps({
        'log': {'level': 'warn'},
        'dns': {'servers': [{'type': 'local', 'tag': 'local'}, {'type': 'https', 'tag': 'remote', 'server': '1.1.1.1', 'detour': '节点'}],
                'rules': [{'domain_suffix': near, 'server': 'local'}], 'final': 'remote', 'strategy': 'ipv4_only'},
        'inbounds': [{'type': 'tun', 'tag': 'tun', 'address': ['172.19.0.1/30', 'fdfe:dcba:9876::1/126'], 'auto_route': True, 'strict_route': True}],
        'outbounds': [{'type': 'selector', 'tag': '节点', 'outbounds': ['自动', *names]},
                      {'type': 'urltest', 'tag': '自动', 'outbounds': names, 'url': CHECK_URL, 'interval': '10m', 'tolerance': 100},
                      *({'type': 'http', 'tag': x['name'], 'server': x['server'], 'server_port': x['port'],
                         'tls': {'enabled': True, 'server_name': x['server']}} for x in spots),
                      {'type': 'direct', 'tag': '直连'}],
        'route': {'rules': [{'action': 'sniff'}, {'protocol': 'dns', 'action': 'hijack-dns'}, {'ip_is_private': True, 'outbound': '直连'},
                            {'domain_suffix': near, 'outbound': '直连'}, {'network': 'udp', 'action': 'reject'}],
                  'default_domain_resolver': 'local', 'auto_detect_interface': True, 'final': '节点'},
    }, ensure_ascii=False, indent=1) + '\n'


EXPORTS = {'surge.txt': surge_lines, 'quanx.txt': quanx_lines, 'singbox.json': singbox_json}


def export_for(name, every, auto, direct=()):
    """没有能用的就报错，不给空的：App 拿到空名单会清掉旧节点，说不定就直连出去了。"""
    if name == 'plain.json':
        if every:
            return json.dumps({'nodes': every}, ensure_ascii=False)
    elif auto:
        return singbox_json(auto, direct) if name == 'singbox.json' else EXPORTS[name](auto)
    raise LookupError('还没有能用的节点')


# ---------------- 固定代理地址 ----------------
# 给自己写的程序用，默认不开。程序里写死一个地址，节点断了、换了，后面自动接到新的那条：
#   http://us:密码@127.0.0.1:18301     用户名就是想要的出口：us、jp-fast、node-02，随便哪条就写 any
PROXY_PORT = int(os.environ.get('URNODE_PROXY_PORT') or 0)
PROXY_PASS = os.environ.pop('URNODE_PROXY_PASS', '')
GATE_MAX, GATE_IDLE, GATE_FLUSH = 200, 300, 60
_tls = ssl.create_default_context()
_gates = set()      # 正开着的连接


class GateError(Exception):
    def __init__(self, code, text, *headers):
        super().__init__(text)
        self.code, self.headers = code, headers


def proxy_pass():
    return PROXY_PASS or _token('proxy_pass')


def exits_for(want):
    """按用户名挑现在能用的节点，快的在前。"""
    want = want.lower()
    region, _, kind = want.partition('-')
    if (region in SLOT_SHORT or region == 'any') and kind in ('', *KINDS):       # 账号也叫 us 的，按地区算
        return script_nodes('' if region in ('any', 'general') else region, kind)
    if not any(a['account'].lower() == want for a in all_accounts()):
        raise GateError(404, f'没有 {want[:40]} 这个出口。用户名写 us、jp-fast 这样的地区，或者账号名，或者 any')
    return [n for n in script_nodes() if n['name'].lower() == want]


def read_head(sock, seconds=20):
    """读到空行为止，返回 (头, 后面多读到的)。"""
    sock.settimeout(seconds)
    data = b''
    while b'\r\n\r\n' not in data:
        got = sock.recv(8192)
        if not got or len(data) > 65536:
            raise OSError('connection closed')
        data += got
    head, _, rest = data.partition(b'\r\n\r\n')
    return head.decode('latin-1'), rest


def dial(node_url, target):
    """经这条节点连到目标。节点的网址就是凭据，只在内存里用，不写日志。"""
    u = urllib.parse.urlsplit(node_url)
    raw = socket.create_connection((u.hostname, u.port or 443), timeout=10)
    try:
        sock = _tls.wrap_socket(raw, server_hostname=u.hostname) if u.scheme == 'https' else raw
        login = base64.b64encode(f'{urllib.parse.unquote(u.username)}:{urllib.parse.unquote(u.password or "")}'.encode()).decode() if u.username else ''
        sock.sendall(f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n'.encode()
                     + (f'Proxy-Authorization: Basic {login}\r\n'.encode() if login else b'') + b'\r\n')
        head, rest = read_head(sock)
        if head.split(None, 2)[1:2] != ['200']:
            raise OSError('node refused')
        return sock, rest
    except BaseException:
        raw.close()
        raise


class HTTPBody:
    """普通 HTTP 每次只转发一条请求。按长度或分块边界截住下一条，不缓存整个上传。"""
    def __init__(self, fields):
        lengths = [v for k, v in fields if k.lower() == 'content-length']
        encodings = [v.lower() for k, v in fields if k.lower() == 'transfer-encoding']
        if (encodings and (encodings != ['chunked'] or lengths)
                or lengths and (len(lengths) != 1 or not re.fullmatch('[0-9]{1,20}', lengths[0]))):
            raise GateError(400, '看不懂请求正文的长度，请重新连接后再试')
        self.left = int(lengths[0]) if lengths else 0
        self.line = b''
        self.next_line = 'size' if encodings else None

    @property
    def done(self):
        return not (self.left or self.next_line)

    def take(self, data):
        out = bytearray()
        pos = 0
        while pos < len(data):
            if self.left:
                n = min(self.left, len(data) - pos)
                out += data[pos:pos + n]
                pos += n
                self.left -= n
                continue
            if not self.next_line:
                break
            end = data.find(b'\n', pos)
            self.line += data[pos:end + 1 if end >= 0 else len(data)]
            if len(self.line) > 65536:
                raise GateError(400, '请求分块太长，请重新连接后再试')
            if end < 0:
                break
            pos = end + 1
            line, self.line = self.line, b''
            if not line.endswith(b'\r\n'):
                raise GateError(400, '请求分块不完整，请重新连接后再试')
            if self.next_line == 'size':
                size = line[:-2].partition(b';')[0].strip()
                if not re.fullmatch(b'[0-9a-fA-F]{1,16}', size):
                    raise GateError(400, '请求分块大小不对，请重新连接后再试')
                self.left = int(size, 16)
                self.next_line = 'end' if self.left else 'trailers'
            elif self.next_line == 'end':
                if line != b'\r\n':
                    raise GateError(400, '请求分块不完整，请重新连接后再试')
                self.next_line = 'size'
            elif line == b'\r\n':
                self.next_line = None
            elif line.partition(b':')[0].strip().lower() == b'proxy-authorization':
                continue
            out += line
        return out


def pump(client, up, body=None):
    """两头来回搬。网站那头断了就结束；程序这头发完就关了发送的，还要等网站把话说完。
    TLS 连接不能两个线程同时读写，所以放在一个线程里轮着来。"""
    other, out, later = {client: up, up: client}, {client: bytearray(), up: bytearray()}, (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError)
    client.setblocking(False)
    up.setblocking(False)
    reading, asked, quiet = {client, up}, True, time.monotonic()
    while True:
        room = [s for s in reading if len(out[other[s]]) < 262144]     # 请求发完了也接着读程序那头，才知道它是不是走了
        ready = {s for s in room if isinstance(s, ssl.SSLSocket) and s.pending()}
        can_read, can_write, _ = select.select(room, [s for s in other if out[s]], [], 0 if ready else GATE_IDLE if client in reading else 5)
        if can_read or can_write or ready:
            quiet = time.monotonic()
        # 程序关了发送，分不清是在等回话还是已经走了。平时照样等；连接过了半数，安静的先收掉，给新来的腾名额
        elif client in reading or time.monotonic() - quiet >= (GATE_IDLE if len(_gates) <= GATE_MAX // 2 else 60 if asked else 15):
            return
        for s in ready.union(can_read):
            try:
                got = s.recv(65536)
            except later:
                continue
            if got:
                got = body.take(got) if s is client and body else got        # 这一条之外的不转发，丢掉
                out[other[s]] += got
                asked = asked if s is client and not got else s is client
            elif s is up:
                client.settimeout(GATE_FLUSH)       # 每送出一截重新计时，程序收得慢也能收完
                while out[client]:
                    del out[client][:client.send(out[client])]
                return
            else:
                reading.discard(client)
        for s in other:
            if out[s]:
                try:
                    del out[s][:s.send(out[s])]
                except later:
                    pass


def gate(client):
    """一个连接：认口令，挑节点，接通，搬数据。第一条接不通就换下一条，最多试三条。"""
    head, rest = read_head(client)
    first, *lines = head.split('\r\n')
    method, target, version = (first.split(' ') + ['', ''])[:3]
    fields = [tuple(x.strip() for x in line.split(':', 1)) for line in lines if ':' in line]
    login = next((v for k, v in fields if k.lower() == 'proxy-authorization'), '')
    try:
        user, _, given = base64.b64decode(login[6:] if login[:6].lower() == 'basic ' else '', validate=True).decode().partition(':')
    except (binascii.Error, UnicodeDecodeError):
        user = given = ''
    if not hmac.compare_digest(given.encode(), proxy_pass().encode()):
        if login:      # 浏览器第一次来都不带口令，等我们要；填错的才让它等一下
            time.sleep(1)
        raise GateError(407, '口令不对，地址在控制台的设置里复制', 'Proxy-Authenticate: Basic realm="URNode"')
    send, body = b'', None
    if method != 'CONNECT':
        # 普通的 http 网页：改写成一条直接的请求，再从节点出去
        u = urllib.parse.urlsplit(target)
        if u.scheme != 'http' or not u.hostname:
            raise GateError(400, '这是代理地址，要填在程序的代理设置里，不是用浏览器打开的')
        path = urllib.parse.urlunsplit(('', '', u.path or '/', u.query, ''))
        body = HTTPBody(fields)
        rest = body.take(rest)
        host = f'[{u.hostname}]' if ':' in u.hostname else u.hostname
        target = f'{host}:{u.port or 80}'
        kept = [f'{k}: {v}' for k, v in fields if k.lower() not in ('host', 'proxy-authorization', 'proxy-connection', 'connection')]
        send = '\r\n'.join([f'{method} {path} HTTP/1.1', f'Host: {target if u.port else host}',
                            *kept, 'Connection: close', '', '']).encode('latin-1')
    if not re.fullmatch(r'[!-~]+:\d{1,5}', target):
        raise GateError(400, '目标地址不对')
    for node in exits_for(user)[:3]:
        try:
            up, early = dial(node['proxy'], target)
        except OSError:
            continue
        with up:
            if method == 'CONNECT':
                client.sendall(b'HTTP/1.1 200 Connection established\r\n\r\n')
            up.sendall(send + rest)
            client.sendall(early)
            return pump(client, up, body)
    raise GateError(503, '现在没有能用的节点，正在抽或者都断着')


def serve_gate(host, port):
    slots = threading.Semaphore(GATE_MAX)
    server = socket.create_server((host, port), backlog=128)

    def handle(client):
        _gates.add(client)
        try:
            with client:
                try:
                    gate(client)
                except GateError as e:
                    body = (str(e) + '\n').encode()
                    client.settimeout(10)
                    client.sendall('\r\n'.join([f'HTTP/1.1 {e.code} URNode', *e.headers, 'Content-Type: text/plain; charset=utf-8',
                                                f'Content-Length: {len(body)}', 'Connection: close', '', '']).encode() + body)
        except (OSError, ValueError):       # 一头先断了，很平常
            pass
        finally:
            _gates.discard(client)
            slots.release()

    def run():
        while True:
            slots.acquire()         # 满了就先不接，新的在门口排队，线程不会越开越多
            client = None
            try:
                client = server.accept()[0]
                threading.Thread(target=handle, args=(client,), daemon=True).start()
            except (OSError, RuntimeError):     # 句柄或线程一时不够，缓一缓接着接
                slots.release()
                if client:
                    client.close()
                if server.fileno() < 0:
                    return
                time.sleep(.5)

    threading.Thread(target=run, name='proxy', daemon=True).start()
    return server


def gate_url(user='us'):
    """端口默认只对装 URNode 的那台机器开放，所以写本机地址。控制台的域名前面是反代，连不到这个端口。"""
    return f'http://{user}:{urllib.parse.quote(proxy_pass(), safe="")}@127.0.0.1:{PROXY_PORT}' if PROXY_PORT else None


def validate_profile(nodes, groups, rules, dns):
    names = {p['name'] for p in nodes + groups} | {'DIRECT', 'REJECT'}
    if len(names) != len(nodes) + len(groups) + 2:
        raise ValueError('订阅节点与策略组名称重复')
    group_names = {g['name'] for g in groups}
    if any(not (g.get('proxies') or g.get('use')) or not set(g.get('proxies') or ()) <= names for g in groups):
        raise ValueError('策略组包含无效节点')
    if any(p['dialer-proxy'] not in group_names for p in nodes if 'dialer-proxy' in p):
        raise ValueError('无效前置中转')
    if any(ns.rpartition('#')[2] not in group_names for ns in dns['nameserver']):
        raise ValueError('DNS 策略组缺失')
    if any(r.removesuffix(',no-resolve').rsplit(',', 1)[-1] not in names for r in rules):
        raise ValueError('分流目标缺失')


def shareable_slots():
    # A second label for the same managed proxy must not bypass its owner's restrictions.
    with lock:
        accounts = all_accounts()
        private = LOCKED | {a['account'] for a in accounts if a['slot'] == 'east'}
        blocked = [proxies_mem[a] for a in private if a in proxies_mem]
        clients = {p['client_id'] for p in blocked if p.get('client_id')}
        urls = {p['url'] for p in blocked if p.get('url')}
        tokens = {p['auth_token'] for p in blocked if p.get('auth_token')}
        result = {}
        for a in accounts:
            key = a['account']
            p = proxies_mem.get(key, {})
            if (key in private or a.get('slot') not in SLOT_SHORT or p.get('client_id') in clients
                    or p.get('url') in urls or p.get('auth_token') in tokens):
                continue
            result[key] = a['slot']
        return result


def friend_items(shared_accounts, numbering=None, every=False, *, portable=False):
    header_auth = not portable and setting('use_header_auth', False)
    with lock:
        slots = shareable_slots()
        shared = list(dict.fromkeys(a for a in shared_accounts if a in slots))
        active = {a: proxies_mem[a] for a in shared if proxies_mem.get(a) and a not in state['redrawing']}
    items, multi = [], len(shared if every else active) > 1
    for idx, acct in enumerate(shared, 1):
        p = active.get(acct)
        if p and not (p.get('server') and p.get('port')):
            p = None
        rs = live_samples(acct, p) if p else []
        good, last = usable(acct, p, rs)
        if elsewhere(acct, last):
            p = None
        if not p and not every:
            continue
        offline = not p or len(rs) >= DOWN_STREAK and all(not r['ok'] for r in rs[:DOWN_STREAK])
        good = good and not offline
        if offline and numbering is not None and not every:
            continue
        kind = account_kind(acct)
        name = node_name(acct, slots[acct], kind, idx=numbering[acct] if numbering else idx if multi else 0)
        items.append(dict(offline=offline, good=good, kind=kind, spot=spot(name, p, kind == 'fast'), tag=hashlib.sha256(p['client_id'].encode()).hexdigest()[:4] if p else None,
                          node=ur_node(name, p, header_auth=header_auth) if p else dict(DEAD_NODE, name=name)))
    return items


def friend_profile(shared_accounts, numbering=None, *, portable=False):
    items = friend_items(shared_accounts, numbering, portable=portable)
    if portable:
        items = friend_auto(items, shared_accounts)
    if not items:
        raise LookupError('分享节点暂不可用')
    nodes = [x['node'] for x in items]
    names = [n['name'] for n in nodes]
    auto = [x['node']['name'] for x in friend_auto(items, shared_accounts)]
    if not auto:
        groups = [group('AI', ['REJECT'] + names)]
    elif len(names) == 1:
        groups = [group('AI', [names[0], 'REJECT'])]
    else:
        groups = [
            group('AI', ['自动选最快'] + names + ['REJECT']),
            group('自动选最快', auto, 'url-test'),
        ]
    return nodes, groups


def friend_auto(items, shared_accounts):
    """和本人订阅一样：查着不合格的不自动用；用过家宽就不自动换到低延迟，要用得自己手选。
    只看分享给他的这几条。别的账号抽没抽到过、移没移除，都不影响他。"""
    seen = setting('home_seen', [])
    home = (any(x['good'] and x['kind'] == 'home' for x in items)
            or any(a in seen and account_kind(a) == 'home' for a in shared_accounts))
    return [x for x in items if x['good'] and (x['kind'] == 'home' or not home)]


def friend_list(shared_accounts, numbering=None):
    items = friend_items(shared_accounts, numbering, every=True)
    out = [x['node'] for x in items]
    for x in friend_auto(items, shared_accounts):
        out += with_auto([x['node']], x['tag'])
    return out or [dict(DEAD_NODE, name='还没有节点')]


def friend_live_groups(shared_accounts):
    if not friend_items(shared_accounts, every=True):
        raise LookupError('分享节点暂不可用')
    return [listed('AI', '^' + MANUAL, ['自动选最快']), listed('自动选最快', ' ~', kind='url-test')]


def console_route(base):
    """控制台自己的网址先直连，不通再走节点：节点断了也打得开，名单也取得到。只在本机或内网用的不需要。"""
    host = urllib.parse.urlsplit(base).hostname or ''
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return (f'DOMAIN,{host},控制台', host) if '.' in host else None
    return (f'IP-CIDR{6 if ip.version == 6 else ""},{ip}/{ip.max_prefixlen},控制台,no-resolve', None) if ip.is_global else None


def yaml_value(v):
    """JSON 写法本来就是合法的 YAML，不用装 PyYAML，也不怕名字里有特殊字符。"""
    return json.dumps(v, ensure_ascii=False, allow_nan=False).replace('\u0085', '\\u0085').replace(
        '\u2028', '\\u2028').replace('\u2029', '\\u2029')


def list_yaml(nodes):
    return 'proxies:\n' + ''.join('  - ' + yaml_value(n) + '\n' for n in nodes)


def clash_yaml(friend_account=None, *, block_udp=None, numbering=None, live=None, require_nodes=False, portable=False, base=None):
    """live 是节点名单的网址：Clash 这一类 App 会自己定时去取。别的 App 不给 live，节点直接写在里面。"""
    friend = friend_account is not None
    default = 'AI' if friend else '家宽'
    if friend:
        # Fail closed: never invoke the owner's builder, even when proxies disappeared.
        shared = [friend_account] if isinstance(friend_account, str) else list(friend_account)
        if not shared:
            raise LookupError('分享节点暂不可用')
        if live:
            nodes, groups, listing = [EMPTY_NODE], friend_live_groups(shared), friend_list(shared, numbering)
        else:
            nodes, groups = friend_profile(shared, numbering, portable=portable)
    elif live:
        groups, listing = owner_live_groups(), owner_list()
        relays, airport = relay_nodes([x['name'] for x in groups + listing]), setting('airport')
        nodes = [EMPTY_NODE, *relays]
        names = [n['name'] for n in relays]
        if airport:      # 不能混进 DIRECT：测速网址在国内直连就很快，那样永远轮不到机场
            front = dict(group('前置中转', names, 'url-test'), use=['机场'], hidden=True)
            if not names:
                del front['proxies']
            groups.append(front)
        elif relays:
            groups.append(group('前置中转', names + ['DIRECT'], 'select'))
    else:
        nodes, groups = owner_profile(portable)
        # 整份下载会替换手机上的旧配置。只剩前置中转也算空，等换完再取。
        if require_nodes and not any(n['type'] == 'http' for n in nodes):
            raise LookupError('还没有能用的节点')

    general = {
        'mixed-port': 7890, 'allow-lan': False, 'mode': 'rule', 'log-level': 'info', 'ipv6': False,
        'unified-delay': True, 'tcp-concurrent': True,
        'profile': {'store-selected': True, 'store-fake-ip': True},
        'keep-alive-idle': 30, 'keep-alive-interval': 15, 'disable-keep-alive': False,
    }
    dns = {
        'enable': True, 'ipv6': False, 'enhanced-mode': 'fake-ip', 'fake-ip-range': '198.18.0.1/16',
        'fake-ip-filter': [
            '*.lan', '*.local', 'localhost', 'time.*.com', 'ntp.*.com', '+.pool.ntp.org',
            '+.msftncsi.com', '+.msftconnecttest.com',
            'localhost.ptlogin2.qq.com', '+.weixin.qq.com',
        ],
        'default-nameserver': ['223.5.5.5', '119.29.29.29'],
        'proxy-server-nameserver': ['https://dns.alidns.com/dns-query'],
        'nameserver-policy': {
            'geosite:cn,private': ['223.5.5.5', '119.29.29.29'],
            '+.cn': ['223.5.5.5', '119.29.29.29'],
        },
        'nameserver': [f'https://{ip}/dns-query#{default}' for ip in ('1.1.1.1', '8.8.8.8')],
    }
    rules = ['GEOSITE,private,DIRECT', 'GEOIP,LAN,DIRECT,no-resolve']       # 家里的路由器、NAS、控制台不绕出去
    base = base or PUBLIC_BASE
    console = console_route(base)
    if console:
        # 直接列出节点，不套自动组：套着的话，App 刚打开那一下会误判成走不通，要等下一轮才重测
        own = [n['name'] for n in nodes if n['type'] == 'http' and 'dialer-proxy' not in n and n is not EMPTY_NODE]
        g = dict(group('控制台', ['DIRECT'] + ([] if live else own), 'fallback'), url=base + '/healthz',
                 interval=LIST_EVERY, hidden=True, **{'expected-status': 200})
        if live:
            g.update(use=[LIST_NAME], filter=' ~')
        rules.append(console[0])
        groups.append(g)
        if console[1]:
            dns['nameserver-policy'][console[1]] = ['223.5.5.5', '119.29.29.29']
    rules.extend(f'PROCESS-NAME,{proc},DIRECT' for proc in DOMESTIC_DIRECT_PROCESSES)
    if not friend:
        for cr in get_custom_rules():
            rules.append(f'DOMAIN-SUFFIX,{cr["domain"]},{cr["target"]}')
    rules.extend(f'DOMAIN-SUFFIX,{dom},DIRECT' for dom in DOMESTIC_DIRECT_DOMAINS)
    if block_udp is None:
        block_udp = setting('block_udp', True)
    if block_udp:
        rules.extend(f'AND,((NETWORK,UDP),(DST-PORT,{port})),REJECT' for port in (3478, 19302, 443))
    for target, domains in AI_DOMAINS.items():
        for domain in domains:
            rules.append(f'DOMAIN-SUFFIX,{domain},{"AI" if friend else target}')
    rules.extend(['GEOSITE,cn,DIRECT', 'GEOIP,CN,DIRECT,no-resolve', 'MATCH,' + default])
    validate_profile(nodes, groups, rules, dns)

    lines = ['# URnetwork · 私有订阅，请勿公开']
    lines += [f'{k}: {yaml_value(v)}' for k, v in general.items()]
    lines += ['dns:'] + [f'  {k}: {yaml_value(v)}' for k, v in dns.items()]
    if live:
        check = {'enable': True, 'url': CHECK_URL, 'interval': 600, 'timeout': 5000, 'lazy': True, 'expected-status': 204}
        # payload：第一次取名单失败时先用这份（老版本的 App 会忽略它）
        sources = {LIST_NAME: {'type': 'http', 'url': live, 'interval': LIST_EVERY, 'proxy': '控制台' if console else 'DIRECT',
                               'health-check': check, 'payload': listing}}
        if not friend and setting('airport'):
            sources['机场'] = {'type': 'http', 'url': setting('airport'), 'interval': 43200, 'proxy': 'DIRECT',
                             'header': {'User-Agent': ['clash.meta']}, 'health-check': check, 'exclude-filter': AIRPORT_NOTES}
        lines += ['proxy-providers:'] + [f'  {k}: {yaml_value(v)}' for k, v in sources.items()]
    for key, entries in [('proxies', nodes), ('proxy-groups', groups)]:
        lines.append(key + (':' if entries else ': []'))
        lines += ['  - ' + yaml_value(entry) for entry in entries]
    lines += ['rules:'] + ['  - ' + r for r in rules]
    return '\n'.join(lines) + '\n'


_token_lock = lock       # 和全局那把是同一把。分成两把时，下载备份和取订阅撞上会互相等死


def _token(name, rotate=False, value=None):
    path = os.path.join(BASE, name)
    with _token_lock:
        if not rotate and value is None and os.path.exists(path):
            if os.name == 'posix' and os.stat(path).st_mode & 0o777 != 0o600:
                os.chmod(path, 0o600)
            with open(path, encoding='ascii') as f:
                token = f.read().strip()
            if token:
                return token
        token = value or pysecrets.token_urlsafe(32)
        fd, tmp = tempfile.mkstemp(dir=BASE, prefix=name + '.')
        try:
            with os.fdopen(fd, 'w', encoding='ascii') as f:
                f.write(token)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        return token


def web_token():
    return _token('web_token')


def sub_token():
    return _token('sub_token')


def friend_token():
    return _token('friend_token')


def friend_accounts_list():
    raw = setting('friend_accounts')
    if not isinstance(raw, list):
        raw = [setting('friend_account')]
    allowed = shareable_slots()
    return list(dict.fromkeys(a for a in raw if isinstance(a, str) and a in allowed))


def friend_info(base=None):
    with _token_lock:
        accts = friend_accounts_list()
        url = f'{base or PUBLIC_BASE}/f/{friend_token()}/sub.yaml' if accts else None
        return {
            'accounts': accts,
            'account': accts[0] if accts else None,
            'url': url,
            'friend_url': url,
        }


def update_friend(body, known, base=None):
    with _token_lock:
        previous = friend_accounts_list()
        revoke, reset = body.get('revoke') is True, body.get('reset') is True
        if revoke:
            selected = []
        elif reset and 'accounts' not in body and 'account' not in body:
            if not previous:
                raise ValueError('当前没有可重置的朋友订阅')
            selected = list(previous)
        else:
            if 'accounts' in body:
                raw = body.get('accounts')
                if not isinstance(raw, list) or not raw:
                    raise ValueError('请至少选择一个已接入账号')
                selected = []
                for a in raw:
                    if not isinstance(a, str) or a not in known:
                        raise ValueError('包含未知账号')
                    if a in LOCKED or account_slot(a) == 'east':
                        raise ValueError('美东节点仅限本人使用，禁止分享')
                    if a not in selected:
                        selected.append(a)
            else:
                account = body.get('account', previous[0] if previous else None)
                if not isinstance(account, str) or account not in known:
                    raise ValueError('请先选择已接入账号')
                if account in LOCKED or account_slot(account) == 'east':
                    raise ValueError('美东节点仅限本人使用，禁止分享')
                selected = [account]
            if not reset:
                avail = [a for a in selected if a in proxies_mem and a not in state['redrawing']]
                if len(avail) != len(selected):
                    raise ValueError('所选账号中有暂不可分配的代理')
        if not set(selected) <= set(shareable_slots()):
            raise ValueError('包含不可分享的节点')
        # Invalidate the old secret before assigning the next set of accounts.
        if revoke or reset or selected != previous:
            _token('friend_token', rotate=True)
        set_setting('friend_accounts', selected)
        set_setting('friend_account', selected[0] if selected else None)
        return {'ok': True, **friend_info(base)}


# ---------------- identity and portal ----------------
SESSION_TTL = 30 * 86400
SESSION_COOKIE = 'urnode_sess'
_login_lock = threading.Lock()
_login_attempts = {}
_hash_slots = threading.BoundedSemaphore(2)
_identity_lock = lock        # 同一把：恢复备份的时候，朋友的旧链接和旧登录读不到新账号


def password_hash(password, salt=None):
    if not isinstance(password, str) or not password.strip() or len(password) > 256:
        raise ValueError('请输入有效口令，最长 256 个字符')
    salt = salt or pysecrets.token_bytes(16)
    with _hash_slots:
        digest = hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=2, maxmem=67108864)
    return 'scrypt$' + salt.hex() + '$' + digest.hex()


def matches_password(password, saved):
    try:
        if not saved:
            password_hash(password, bytes(16))
            return False
        return hmac.compare_digest(password_hash(password, bytes.fromhex(saved.split('$')[1])), saved)
    except (IndexError, ValueError, TypeError):
        return False


def signed_id(purpose, value):
    return hmac.new(web_token().encode(), (purpose + ':' + value).encode(), 'sha256').hexdigest()


def new_session(friend_id=None):
    sid = pysecrets.token_urlsafe(32)
    timestamp = int(time.time())
    with db() as c:
        c.execute('delete from sessions where expires<=?', (timestamp,))
        c.execute('insert into sessions values(?,?,?)',
                  (hashlib.sha256(sid.encode()).hexdigest(), friend_id, timestamp + SESSION_TTL))
    return sid + '.' + signed_id('session', sid)


def session_identity(headers):
    try:
        cookie = SimpleCookie(headers.get('Cookie', ''))
        raw = cookie[SESSION_COOKIE].value
    except (CookieError, KeyError):
        return None
    if not re.fullmatch(r'[\w-]{43}\.[0-9a-f]{64}', raw, flags=re.ASCII):
        return None
    sid, signature = raw.split('.')
    if not hmac.compare_digest(signature, signed_id('session', sid)):
        return None
    digest = hashlib.sha256(sid.encode()).hexdigest()
    with db() as c:
        row = c.execute('''select s.friend_id,f.username,f.display_name from sessions s
            left join friends f on f.id=s.friend_id
            where s.digest=? and s.expires>? and (s.friend_id is null or f.enabled=1)''',
            (digest, int(time.time()))).fetchone()
    if row is None:
        return None
    admin = row['friend_id'] is None
    return dict(role='admin' if admin else 'friend', friend_id=row['friend_id'], digest=digest,
                username='admin' if admin else row['username'],
                display_name='管理员' if admin else row['display_name'] or row['username'])


def reserve_login(ip):
    # Count pending attempts too, so parallel requests cannot skip the per-IP limit.
    now_s = time.monotonic()
    with _login_lock:
        if len(_login_attempts) > 2048:
            for key, attempts in list(_login_attempts.items()):
                if attempts[-1] <= now_s - 300:
                    del _login_attempts[key]
            if len(_login_attempts) > 4096 and ip not in _login_attempts:
                return None
        recent_attempts = [t for t in _login_attempts.get(ip, []) if t > now_s - 300]
        if len(recent_attempts) >= 6:
            return None
        _login_attempts[ip] = recent_attempts + [now_s]
        return now_s


def release_login(ip, attempt):
    with _login_lock:
        # A successful friend login must not clear failed admin attempts from this IP.
        attempts = _login_attempts.get(ip, [])
        if attempt in attempts:
            attempts.remove(attempt)
        if not attempts:
            _login_attempts.pop(ip, None)


def is_admin_password(password, saved):
    # web_token remains the session signing key, but only bootstraps the first password.
    if saved is None:
        return hmac.compare_digest(password.encode(), web_token().encode())
    return matches_password(password, saved)


def authenticate(body):
    username, password = body.get('username', ''), body.get('password', '')
    if (not isinstance(username, str) or not isinstance(password, str)
            or not 1 <= len(password) <= 256 or len(username) > 64):
        return None
    username = username.strip().lower()
    if username in ('', 'admin'):
        saved = setting('admin_pass_hash')
        if is_admin_password(password, saved):
            with _identity_lock:
                if saved == setting('admin_pass_hash'):
                    return new_session()
        return None
    with db() as c:
        row = c.execute('select id,pass_hash from friends where username=? and enabled=1', (username,)).fetchone()
    if not matches_password(password, row['pass_hash'] if row else None) or not row:
        return None
    with _identity_lock, db() as c:
        if c.execute('select 1 from friends where id=? and enabled=1 and pass_hash=?', tuple(row)).fetchone():
            return new_session(row['id'])
    return None


def bootstrap_password(password):
    """URNODE_PASSWORD 只设置首个管理口令；在控制台改过之后不再生效。"""
    if not password or setting('admin_pass_hash') is not None:
        return
    if len(password) < 10 or password == 'at-least-10-characters':
        raise SystemExit('URNODE_PASSWORD 要换成你自己的口令，至少 10 位')
    set_setting('admin_pass_hash', password_hash(password))


# 备份里有账号凭据，由浏览器用登录口令加密后才存成文件。登录口令和检测历史不在备份里。
BACKUP_SETTINGS = {
    'extra_accounts': list, 'account_slots': dict, 'account_kinds': dict, 'account_isps': dict, 'pinned_accounts': list,
    'custom_rules': list, 'friend_accounts': list, 'servers': list, 'komari_url': str, 'notify': dict,
    'auto_redraw': bool, 'block_udp': bool, 'use_header_auth': bool, 'second_check': bool, 'update_check': bool,
    'airport': str, 'home_seen': list,
}
BACKUP_TABLES = {
    'friends': ('id', 'username', 'display_name', 'pass_hash', 'sub_token', 'allowed_accounts', 'selected_accounts',
                'block_udp', 'enabled', 'created_at', 'updated_at'),
    'verified_ips': ('ip', 'fraud', 'residential', 'broadcast', 'note', 'verified_at'),
    'homes': ('account', 'provider', 'loc', 'client_id'),
}


def export_backup():
    with lock:
        saved = {k: setting(k) for k in BACKUP_SETTINGS}
        # 恢复会逐条检查名字，不能把旧文件里的无效条目带进备份。
        credentials = {a: k for a, k in keys().items() if re.fullmatch(r'[A-Za-z0-9_.-]{2,40}', a)}
        if any(a['account'] not in credentials for a in saved['extra_accounts'] or []):
            raise AccountInputError('keys.json 里缺少账号的 Key。请在控制台补齐 Key 再备份')
        with db() as c:
            tables = {t: [[r[k] for k in cols] for r in c.execute(f'select {",".join(cols)} from {t}')]
                      for t, cols in BACKUP_TABLES.items()}
        return {'format': 1, 'version': VERSION, 'time': iso(now()), 'keys': credentials, 'relays': load_relays(),
                'settings': {k: v for k, v in saved.items() if v is not None}, 'tables': tables,
                'tokens': {'sub_token': sub_token(), 'friend_token': friend_token()}}


@contextmanager
def files_together(*paths):
    """几个文件一起换，中途出错就全放回原来的。放回去只是改名，磁盘满了也退得回来。"""
    had = {}
    try:
        for p in paths:
            old = os.path.exists(p)
            if old:
                with open(p, 'rb') as src, os.fdopen(os.open(p + '.old', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'wb') as dst:
                    shutil.copyfileobj(src, dst)
            had[p] = old        # 副本写完整了才算数，写到一半就断的不能拿来盖原件
        yield
    except BaseException:
        for p, old in had.items():
            if old and os.path.exists(p + '.old'):
                os.replace(p + '.old', p)
            elif not old and os.path.exists(p):
                os.unlink(p)
        raise
    finally:
        for p in paths:
            with suppress(OSError):     # 事情已经定了，副本一时删不掉不算失败，下次会盖掉
                os.unlink(p + '.old')


@contextmanager
def everyone_idle(seconds=90):
    """叫停所有账号，等手头的事都放下，期间不让别的动它们。没办成的话，被叫停的接着抽。"""
    end, held, drawing = time.monotonic() + seconds, {}, []
    try:
        while True:
            with lock:
                # 还在接入的新号，名单里没有，锁已经有了。拿着全局锁再点一次名，点齐了才动手，新的进不来
                rest = sorted(({a['account'] for a in all_accounts()} | set(_account_locks)) - set(held))
                if not rest:
                    yield
                    drawing.clear()
                    return
            for account in rest:
                if account in state['redrawing']:
                    drawing.append(account)
                halt(account)
                guard = account_lock(account)
                if not guard.acquire(timeout=max(0, end - time.monotonic())):
                    raise AccountInputError('有账号还在忙，过一分钟再试。没有做任何改动')
                held[account] = guard
    finally:
        for guard in held.values():
            guard.release()
        for account in drawing:
            if not protected(account):      # 等的这会儿用户自己点了停，就不再抽
                schedule_redraw(account, '接着抽', 'auto')


def restore_backup(data, replace=False):
    """先查完整份备份再动手，要么全换，要么都不换。返回恢复的账号数。"""
    name = re.compile(r'[A-Za-z0-9_.-]{2,40}').fullmatch
    try:
        if type(data['format']) is not int or data['format'] > 1:
            raise AccountInputError('这份备份来自更新的版本，请先升级 URNode 再恢复')
        saved, tables, tokens = data['settings'], data['tables'], data['tokens']
        accts = [a['account'] for a in saved.get('extra_accounts', [])]
        rows = {t: [tuple(row) for row in tables[t]] for t in BACKUP_TABLES}
        good = (all(name(a) for a in accts) and set(accts) <= set(data['keys'])
                and all(name(a) and isinstance(k, str) and re.fullmatch(r'[!-~]+', k) for a, k in data['keys'].items())
                and all(type(v) is BACKUP_SETTINGS[k] for k, v in saved.items() if k in BACKUP_SETTINGS)
                and all(v in SLOT_LABEL for v in saved.get('account_slots', {}).values())
                and all(a.get('slot', 'general') in SLOT_LABEL for a in saved.get('extra_accounts', []))
                and all(re.fullmatch(r'[\w-]{43}', tokens[t], re.A) for t in ('sub_token', 'friend_token'))
                and all(x['name'] and x['type'] and x['server'] and x['port'] for x in data['relays'])
                and all(len(row) == len(BACKUP_TABLES[t]) for t in rows for row in rows[t])
                and all(isinstance(json.loads(row[i]), list) for row in rows['friends'] for i in (5, 6))
                and all(isinstance(json.loads(row[2]), dict) for row in rows['homes']))
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
        if isinstance(e, AccountInputError):
            raise
        good = False
    if not good:
        raise AccountInputError('备份内容不完整或被改过，没有做任何改动')
    if all_accounts() and not replace:
        raise AccountInputError('这里已经有账号，恢复会整个替换掉')
    # 1.3 的备份里没记抽到过家宽没有，当作都抽到过：宁可先断着，也不悄悄走机房
    saved.setdefault('home_seen', [a for a in accts if saved.get('account_kinds', {}).get(a) != 'fast'])
    paths = [f'{BASE}/keys.json', RELAY_PATH, *(os.path.join(BASE, t) for t in ('sub_token', 'friend_token'))]
    with everyone_idle(), lock:
        # 等账号锁时，另一个窗口可能刚接入了第一个账号。
        if not replace and all_accounts():
            raise AccountInputError('刚接入了新账号。请刷新页面，确认要替换后再恢复')
        for a in list(state['redrawing']):
            halt(a)
        with files_together(*paths), db() as c:
            for k in BACKUP_SETTINGS:
                c.execute('delete from settings where k=?', (k,))
                if k in saved:
                    c.execute('insert into settings values(?,?)', (k, json.dumps(saved[k])))
            # 分享要重新问过；上一批账号留下的结果也不带过来
            c.execute("delete from settings where k in ('friend_account','notify_state','share_stats','share_last','last_round','rejected','sub_fast')")
            c.execute('delete from sessions where friend_id is not null')
            c.execute('delete from probes')     # 名字一样的账号，以前查的不是它
            c.execute('delete from sites')
            for t, cols in BACKUP_TABLES.items():
                c.execute(f'delete from {t}')
                c.executemany(f'insert into {t}({",".join(cols)}) values({",".join("?" * len(cols))})', rows[t])
            # 数据库提交前写好这几个文件，哪一步失败都整个退回
            save_keys(data['keys'])
            save_relays(data['relays'])
            for t in ('sub_token', 'friend_token'):
                _token(t, value=tokens[t])
        proxies_mem.clear()
        state['key_bad'].clear()       # 同名账号也可能已经换了 Key，等新请求确认
        state['network'].clear()
        state['keepers'].clear()
        state['cooldown'].clear()
        state['rounds'].clear()
        state['setup_error'] = None
    return len(accts)


def parse_choice(region, kind):
    """地区可写 us、US、美国；类型可写 home/家宽、fast/低延迟。"""
    region, kind = region.strip() or 'us', kind.strip().lower() or 'home'
    slot = region.lower() if region.lower() in SLOT_TARGET else next(
        (k for k, zh in SLOT_SHORT.items() if zh == region and k in SLOT_TARGET), None)
    kind = {'家宽': 'home', '低延迟': 'fast'}.get(kind, kind)
    if slot is None:
        raise SystemExit('URNODE_REGION 不认识，可填 us、tw、hk 这样的代码或中文地区名')
    if kind not in KINDS:
        raise SystemExit('URNODE_KIND 只能填 home（家宽）或 fast（低延迟）')
    return slot, kind


def bootstrap_account(api_key, slot, kind, tries=5, wait=15):
    """用环境变量接入第一个账号并自动开抽。已经有账号、或者这个 Key 接过又被移除了，就不再接。"""
    try:
        if needs_first_key(api_key):
            state['setup_busy'] = True
            _bootstrap_account(api_key, slot, kind, tries, wait)
    finally:
        state['setup_busy'] = False
    if api_key and api_key in keys().values():
        set_setting('first_key', key_mark(api_key))


def key_mark(api_key):
    return hashlib.sha256(api_key.encode()).hexdigest()


def needs_first_key(api_key):
    return bool(api_key) and not all_accounts() and setting('first_key') != key_mark(api_key)


def _bootstrap_account(api_key, slot, kind, tries, wait):
    for i in range(tries):
        if all_accounts():   # 用户已经在页面上手动接入
            return
        try:
            log('自动接入', add_or_update_account('node-01', api_key=api_key, slot=slot, kind=kind))
            state['setup_error'] = None
            return
        except InvalidKey as e:
            state['setup_error'] = str(e)
            log('自动接入失败', str(e))
            return
        except AccountInputError as e:
            error = str(e)
        except Exception:
            error = '网络或数据目录异常'
        state['setup_error'] = error
        log('自动接入失败', f'{i + 1}/{tries}', error)
        if i + 1 < tries:
            time.sleep(wait)


def change_admin_password(password):
    hashed = password_hash(password)
    with _identity_lock:
        with db() as c:
            c.execute('insert or replace into settings values(?,?)', ('admin_pass_hash',json.dumps(hashed)))
            c.execute('delete from sessions where friend_id is null')
        return new_session()


def friend_scope(row):
    # A restricted list that no longer has a valid member must never become "all".
    slots = shareable_slots()
    allowed, selected = json.loads(row['allowed_accounts']), json.loads(row['selected_accounts'])
    if not isinstance(allowed, list) or not isinstance(selected, list):
        return {}, []
    pool = {a: s for a, s in slots.items() if not allowed or a in allowed}
    return pool, list(dict.fromkeys(a for a in selected if isinstance(a, str) and a in pool))


def friend_revision(row):
    # 同一秒内也可能改两次。只比较管理员能改的内容，朋友自己选节点不影响编辑。
    fields = ('id', 'username', 'display_name', 'allowed_accounts', 'enabled', 'sub_token', 'pass_hash')
    return signed_id('friend-edit', json.dumps([row[k] for k in fields]))[:24]


def public_friend(row, base):
    pool, chosen = friend_scope(row)
    restricted = bool(json.loads(row['allowed_accounts']))
    return dict(id=row['id'], revision=friend_revision(row), username=row['username'], display_name=row['display_name'],
                allowed_accounts=list(pool) if restricted else [], restricted=restricted,
                selected_accounts=chosen, enabled=bool(row['enabled']), block_udp=bool(row['block_udp']),
                sub_url=f'{base}/f/{row["sub_token"]}/sub.yaml', created_at=row['created_at'],
                updated_at=row['updated_at'])


def list_friends(base):
    with db() as c:
        rows = c.execute('select * from friends order by id').fetchall()
    return [public_friend(r, base) for r in rows]


def update_portal_friend(body, base):
    fid = body.get('id')
    if fid is not None and type(fid) is not int:
        raise ValueError('朋友编号无效')
    if any(k in body and type(body[k]) is not bool for k in ('delete','reset_token','enabled','block_udp')):
        raise ValueError('开关参数无效')
    if fid is None and (body.get('delete') or body.get('reset_token')):
        raise ValueError('缺少朋友编号')
    new_hash = password_hash(body.get('password')) if fid is None or body.get('password') else None
    with _identity_lock, db() as c:
        old = c.execute('select * from friends where id=?', (fid,)).fetchone() if fid is not None else None
        if fid is not None and not old:
            raise ValueError('账号不存在')
        if old and 'revision' in body and body['revision'] != friend_revision(old):
            raise ValueError('这个朋友的设置已更改。请刷新页面，核对授权范围后再试')
        if body.get('delete'):
            c.execute('delete from sessions where friend_id=?', (fid,))
            c.execute('delete from friends where id=?', (fid,))
            return None
        name = body.get('username', old['username'] if old else '')
        display = body.get('display_name', old['display_name'] if old else '')
        if not isinstance(name,str) or not re.fullmatch(r'[A-Za-z0-9._-]{1,40}', name.strip()):
            raise ValueError('用户名限 1–40 个字母、数字、点、下划线或短横线')
        name = name.strip().lower()
        if name == 'admin':
            raise ValueError('admin 为保留名称')
        if not isinstance(display,str) or len(display) > 60:
            raise ValueError('备注名最长 60 个字符')
        scope = shareable_slots()
        if 'allowed_accounts' in body:
            raw = body['allowed_accounts']
            if not isinstance(raw, list) or any(not isinstance(a, str) for a in raw):
                raise ValueError('授权范围应为账号列表')
            allowed = list(dict.fromkeys(a for a in raw if a in scope))
            if raw and not allowed:
                raise ValueError('指定范围内没有可分享节点')
        else:
            allowed = json.loads(old['allowed_accounts']) if old else []
        pool = [a for a in scope if not allowed or a in allowed]
        if old:
            chosen = [a for a in json.loads(old['selected_accounts']) if a in pool]
        else:
            chosen = [a for a in pool if a in proxies_mem and a not in state['redrawing']][:1]
        enabled = body.get('enabled', bool(old['enabled']) if old else True)
        udp = body.get('block_udp', bool(old['block_udp']) if old else True)
        token = old['sub_token'] if old and not body.get('reset_token') else pysecrets.token_urlsafe(32)
        timestamp = iso(now())
        fields = (name, display.strip(), new_hash or old['pass_hash'], token, json.dumps(allowed),
                  json.dumps(chosen), int(udp), int(enabled), timestamp)
        if old:
            c.execute('''update friends set username=?,display_name=?,pass_hash=?,sub_token=?,
                         allowed_accounts=?,selected_accounts=?,block_udp=?,enabled=?,updated_at=? where id=?''',
                      (*fields, fid))
            if not enabled or new_hash or name != old['username']:
                c.execute('delete from sessions where friend_id=?', (fid,))
        else:
            fid = c.execute('''insert into friends(username,display_name,pass_hash,sub_token,
                    allowed_accounts,selected_accounts,block_udp,enabled,updated_at,created_at)
                    values(?,?,?,?,?,?,?,?,?,?)''', (*fields, timestamp)).lastrowid
        row = c.execute('select * from friends where id=?', (fid,)).fetchone()
    return public_friend(row, base)


def portal_state(identity, base, body=None):
    with _identity_lock, db() as c:
        row = c.execute('''select f.* from friends f join sessions s on s.friend_id=f.id
                            where s.digest=? and s.expires>? and f.enabled=1''',
                        (identity['digest'], int(time.time()))).fetchone()
        if not row:
            raise LookupError
        pool, chosen = friend_scope(row)
        ids = {signed_id('node-' + str(row['id']), a)[:24]: a for a in pool}
        token, block = row['sub_token'], bool(row['block_udp'])
        if body is not None:
            if not body or set(body) - {'selected_ids','selected_accounts','block_udp','reset_token'}:
                raise ValueError('仅可更新本人订阅选项')
            if 'selected_ids' in body and 'selected_accounts' in body:
                raise ValueError('请使用一份节点列表')
            if 'selected_ids' in body or 'selected_accounts' in body:
                selection = body.get('selected_ids', body.get('selected_accounts'))
                if (not isinstance(selection,list) or not selection or
                        any(not isinstance(i,str) or i not in ids for i in selection)):
                    raise ValueError('请至少选择一个授权节点')
                chosen = list(dict.fromkeys(ids[i] for i in selection))
            block = body.get('block_udp', block)
            if type(block) is not bool or type(body.get('reset_token', False)) is not bool:
                raise ValueError('开关参数无效')
            if body.get('reset_token'):
                token = pysecrets.token_urlsafe(32)
            c.execute('update friends set selected_accounts=?,block_udp=?,sub_token=?,updated_at=? where id=?',
                      (json.dumps(chosen), int(block), token, iso(now()), row['id']))
    nodes = []
    for idx,(nid, acct) in enumerate(ids.items(), 1):
        p = proxies_mem.get(acct)
        rows = live_samples(acct, p) if p else []
        if rows and elsewhere(acct, next((r for r in rows[:DOWN_STREAK] if r.get('ok')), {})):
            rows = []  # 和朋友订阅一样，不把别的地区的结果算给新地区
        stats = stability_stats(rows)
        last = rows[0] if rows else {}
        lastok = next((r for r in rows if r.get('ok')), {})
        label = node_name(acct, pool[acct], account_kind(acct), idx=idx)
        nodes.append(dict(id=nid, label=label, number=idx, slot=pool[acct],
                          region=SLOT_SHORT[pool[acct]], city=lastok.get('city') or '',
                          online=bool(last.get('ok') and acct not in state['redrawing']),
                          fraudScore=lastok['fraud'] if has_verified_score(lastok) else None,
                          warm_p50_ms=stats['warm_p50_ms'], same_ip_pct=stats['same_ip_pct']))
    return dict(ok=True, nodes=nodes, selected_ids=[i for i,a in ids.items() if a in chosen],
                block_udp=block, sub_url=f'{base}/f/{token}/sub.yaml')


def friend_download(token, live=None, listing=False, export=None, *, portable=False, base=None):
    # Resolve the bearer capability against the current grant at download time.
    with _token_lock:
        if hmac.compare_digest(token, friend_token()):
            accounts = friend_accounts_list()
            if not accounts:
                raise PermissionError
            if export:
                return export_for(export, *friend_spots(accounts))
            return list_yaml(friend_list(accounts)) if listing else clash_yaml(accounts, live=live, portable=portable, base=base)
    with _identity_lock, db() as c:
        row = c.execute('select * from friends where sub_token=? and enabled=1', (token,)).fetchone()
        if not row:
            raise PermissionError
        pool, selected = friend_scope(row)
        numbering = {a: i for i, a in enumerate(pool, 1)}
        if export:
            return export_for(export, *friend_spots(selected, numbering))
        if listing:
            return list_yaml(friend_list(selected, numbering))
        return clash_yaml(selected, block_udp=bool(row['block_udp']), numbering=numbering, live=live, portable=portable, base=base)


def parse_networks(text):
    try:
        return tuple(ipaddress.ip_network(x.strip()) for x in text.split(',') if x.strip())
    except ValueError:
        raise SystemExit('URNODE_TRUSTED_PROXY 应为逗号分隔的网段，例如 172.16.0.0/12') from None


# 只有来自这些地址的请求，才采信它带来的 X-Real-IP 和 X-Forwarded-Proto
TRUSTED_PROXY = parse_networks('127.0.0.1/32,::1/128,' + os.environ.get('URNODE_TRUSTED_PROXY', ''))
LIST_APPS = re.compile('clash|mihomo', re.I)       # FlClash、Clash Verge、Clash Meta、Clash Mi 这些，用的都是同一个核心
OTHER_APPS = re.compile('stash|hiddify|karing|sing-?box|v2ray|neko|surfboard|shadowrocket|surge|loon|quantumult', re.I)
GROUP_APPS = re.compile('stash|v2rayn(?!g)', re.I)          # 不会自己取名单，但认得订阅里的分组
STATIC_FILES = {'qrcode.js': 'application/javascript; charset=utf-8', 'icon.png': 'image/png',
                'manifest.webmanifest': 'application/manifest+json; charset=utf-8'}
MANIFEST = {'name': 'URNode', 'short_name': 'URNode', 'start_url': './', 'display': 'standalone',
            'background_color': '#f4f7fb', 'theme_color': '#f4f7fb',
            'icons': [{'src': 'icon.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': p}
                      for p in ('any', 'maskable')]}


def check_json(value, depth=0):
    """登录和恢复之前就拦下无法写入数据库或发回浏览器的值。"""
    if depth > 64:
        raise ValueError
    if isinstance(value, str):
        value.encode('utf-8')   # JSON 可以解出半个表情符号，UTF-8 不能
    elif isinstance(value, float) and not math.isfinite(value):
        raise ValueError
    elif isinstance(value, dict):
        for key, child in value.items():
            key.encode('utf-8')
            check_json(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            check_json(child, depth + 1)


def origin_of(url):
    """网址里的协议、主机和端口，默认端口不写。认不出来就是空的。"""
    m = re.match(r'(https?)://([a-z0-9._-]+|\[[0-9a-f:.]+\])(:\d{1,5})?(?:/|$)', (url or '').strip().lower())
    return f'{m[1]}://{m[2]}' + ('' if m[3] == {'http': ':80', 'https': ':443'}[m[1]] else m[3] or '') if m else ''


def opened_before():
    """管理员打开过的网址：{Host: 完整网址}，最近的排前面。"""
    try:
        return setting('opened') or {}
    except sqlite3.Error:
        return {}


def at_home(url):
    """本机、内网的网址，出了家门就打不开。"""
    host = re.sub(r'^\w+://|(:\d+)?(/.*)?$', '', url).strip('[]')
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return '.' not in host or host.endswith(('.local', '.lan', '.home', '.internal', '.arpa', '.localdomain'))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype='application/json; charset=utf-8', extra_headers=None):
        if not isinstance(body, (bytes, bytearray)):
            body = (json.dumps(body, ensure_ascii=False) if not isinstance(body, str) else body).encode()
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Robots-Tag', 'noindex')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(body)

    def session_header(self, value=''):
        ttl = SESSION_TTL if value else 0
        return {'Set-Cookie': f'{SESSION_COOKIE}={value}; Path={self.prefix}/; HttpOnly; SameSite=Lax; Max-Age={ttl}'
                + ('; Secure' if self.secure else '')}

    def from_proxy(self):
        peer = ipaddress.ip_address(self.client_address[0])
        return any(peer in net for net in TRUSTED_PROXY)

    def client_ip(self):
        peer = self.client_address[0]
        if self.from_proxy():
            forwarded = self.headers.get('X-Real-IP', '')
            try:
                return str(ipaddress.ip_address(forwarded.strip().split('%')[0]))
            except ValueError:
                pass
        return peer

    def locate(self):
        """控制台开在哪个网址，订阅链接和 Cookie 都照它来，不用先填外网地址：域名、公网 IP、内网 IP、换过的端口都行。
        网页发来的请求里写着自己的网址。App 来更新订阅时没写，就用管理员在这个主机名下打开过的那个。"""
        self.host, site = self.headers.get('Host', '').strip().lower(), self.headers.get('Sec-Fetch-Site')
        public = urllib.parse.urlsplit(PUBLIC_BASE)
        fixed = public.hostname not in ('127.0.0.1', 'localhost')
        said = origin_of(self.headers.get('Origin') or self.headers.get('Referer'))
        # same-origin 是浏览器自己写的，网页改不了。http 的网页和老浏览器不写，就和 Host、填好的外网地址对一下
        own = site == 'same-origin' or site is None and said in (origin_of(said.partition('/')[0] + '//' + self.host), origin_of(PUBLIC_BASE))
        self.page = said if own else ''
        self.secure = self.page.startswith('https') if self.page else public.scheme == 'https' or (
            self.from_proxy() and self.headers.get('X-Forwarded-Proto', '').lower() == 'https')
        self.usual = opened_before().get(self.host)
        if not self.usual:
            m = re.fullmatch(r'(localhost|[\d.]+|\[[\da-f:.]+\])(:\d{1,5})?', self.host)
            here = m and f'{"https" if self.secure else "http"}://{"127.0.0.1" if m[1] == "localhost" else m[1]}{m[2] or ""}{public.path}'
            self.usual = here if here and not fixed and at_home(here) else PUBLIC_BASE
        self.base = self.usual if not self.page else PUBLIC_BASE if fixed and at_home(self.page) else (
            re.sub(r'//localhost(?=:|$)', '//127.0.0.1', self.page) + self.prefix)

    def remember(self):
        """管理员在哪个网址打开的，记下来，App 来更新订阅时用得上。内网的不能盖掉外网的。"""
        if self.page and self.base != self.usual and (at_home(self.usual) or not at_home(self.base)):
            rest = [(k, v) for k, v in opened_before().items() if k != self.host]
            with suppress(sqlite3.Error):       # 磁盘满了记不下来，照样能用
                set_setting('opened', dict([(self.host, self.base)] + rest[:19]))

    def route(self):
        raw = self.path.split('?', 1)[0]
        self.prefix = '/urnode' if raw == '/urnode' or raw.startswith('/urnode/') else ''
        self.locate()
        self.identity = None
        self.download = None
        if not raw.isascii() or not raw.startswith('/') or '//' in raw:
            return None
        if raw == '/urnode' and self.command != 'POST':
            return 'redirect'
        path = raw[len(self.prefix):].strip('/')
        parts = path.split('/')
        # 同一浏览器的窗口共用 Cookie。旧窗口不能把新登录的朋友当成自己，替他重置链接。
        viewer = self.headers.get('X-URNode-User')
        if viewer is not None:
            self.identity = session_identity(self.headers)
            if not self.identity or viewer != self.identity['username']:
                return 'forbidden'
        if parts[0] in ('s', 'f'):
            files = ('sub.yaml', 'nodes.yaml', 'plain.json', *EXPORTS, *(('nodes.json', 'proxies.txt') if parts[0] == 's' else ()))
            if self.command == 'POST' or len(parts) != 3 or parts[2] not in files:
                return None
            if parts[0] == 's' and not hmac.compare_digest(parts[1], sub_token()):
                return None
            self.download = parts
            return parts[2]
        if self.command != 'POST' and path in ('','login','index.html'):
            return 'page'
        if self.command != 'POST' and path in ('healthz', *STATIC_FILES):
            return path
        if parts[0] != 'api':
            return None
        if viewer is None:
            self.identity = session_identity(self.headers)
        if path in ('api/auth/me','api/auth/login','api/auth/logout'):
            return path
        role = (self.identity or {}).get('role')
        if path in ('api/portal/state','api/portal/selection'):
            return path if role == 'friend' else 'forbidden'
        if role == 'admin':
            self.remember()
            return path
        return 'forbidden'

    def live_list(self):
        """这个 App 能不能自己定时来取节点名单：能就返回名单的网址。网址后面加 ?full=1 可以强制把节点写在订阅里。"""
        agent, public = self.headers.get('User-Agent', ''), urllib.parse.urlsplit(self.base)
        port = ':443' if public.scheme == 'https' else ':80'
        same = self.headers.get('Host', '').lower().removesuffix(port) == public.netloc.lower().removesuffix(port)
        query = self.path.partition('?')[2]
        if 'full' in query or 'download' in query or not same or not LIST_APPS.search(agent) or OTHER_APPS.search(agent):
            return None
        return f'{self.base}/{self.download[0]}/{self.download[1]}/nodes.yaml'

    def mine(self, build):
        """算本人订阅的内容。算之前再对一次令牌：中间正好恢复了备份，旧链接就失效，拿不到新账号的节点。"""
        with lock:
            if not hmac.compare_digest(self.download[1], sub_token()):
                raise PermissionError
            return build()

    def do_GET(self):
        r = self.route()
        if r is None:
            return self.send(404, {'error': 'not found'})
        if r == 'forbidden':
            return self.send(403, {'error': '无权访问'})
        if r == 'redirect':
            return self.send(302, '', 'text/plain', {'Location':self.prefix+'/'})
        if r == 'page':
            with open(os.path.join(STATIC_DIR, 'index.html'), 'rb') as page:
                return self.send(200, page.read(), 'text/html; charset=utf-8')
        if r == 'healthz':
            return self.send(200, {'ok': True})
        if r == 'manifest.webmanifest':
            return self.send(200, json.dumps(MANIFEST, ensure_ascii=False), STATIC_FILES[r])
        if r in STATIC_FILES:
            with open(os.path.join(STATIC_DIR, r), 'rb') as f:
                return self.send(200, f.read(), STATIC_FILES[r])
        if r == 'api/auth/me':
            who = self.identity or {}
            return self.send(200, dict(authenticated=bool(who), role=who.get('role'),
                username=who.get('username'), display_name=who.get('display_name')))
        if r == 'api/portal/state':
            try:
                with lock:
                    seen = portal_state(self.identity, self.base)
                return self.send(200, seen)
            except LookupError:
                return self.send(403, {'error':'登录已失效'})
        if r == 'api/regions':
            return self.send(200, {'regions': region_list()})
        if r == 'api/friends':
            return self.send(200, {'friends':list_friends(self.base), 'login_url': self.base + '/'})
        if r == 'api/events':
            return self.send(200, {'events':event_log(full=True)})
        if r == 'api/verified-ips':
            return self.send(200, {'ips': verified_ips()})
        if r == 'api/state':
            return self.send(200, build_state())
        if r == 'api/share':
            return self.send(200, {'on': setting('share_stats'), 'url': SHARE_URL, 'sample': setting('last_round'), 'last': setting('share_last')})
        if r == 'api/subscription-info':
            with _token_lock:
                info = friend_info(self.base)
                root = f'{self.base}/s/{sub_token()}/'
            return self.send(200, {'url': root + 'sub.yaml', 'script_url': root, 'proxy_url': gate_url(),
                                   'admin_url': self.base+'/',
                                   'friend_url': info['url'], 'friend_account': info['account'],
                                   'friend_accounts': info['accounts']})
        if r == 'api/friend-sub':
            return self.send(200, friend_info(self.base))
        if r in ('nodes.json', 'proxies.txt'):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)
            every = r == 'nodes.json' and (q.get('all') or ['0'])[0].lower() in ('', '1', 'true')
            try:
                nodes = self.mine(lambda: script_nodes(*((q.get(k) or [''])[0].lower() for k in ('region', 'kind')), every=every))
            except PermissionError:
                return self.send(404, {'error': 'not found'})
            if r == 'nodes.json':
                return self.send(200, {'generated_at': iso(now()), 'nodes': nodes})
            if not nodes:       # 不能回空内容：脚本拿着空地址会直接用自己的 IP 出去
                return self.send(503, 'no node ready\n', 'text/plain; charset=utf-8')
            return self.send(200, ''.join(n['proxy'] + '\n' for n in nodes), 'text/plain; charset=utf-8')
        if r == 'plain.json' or r in EXPORTS:
            who, token, _ = self.download
            try:
                if who == 'f':
                    content = friend_download(token, export=r)
                else:
                    content = self.mine(lambda: export_for(r, *owner_spots(), [x['domain'] for x in get_custom_rules() if x['target'] == 'DIRECT']))
            except PermissionError:
                return self.send(404, {'error': 'not found'})
            except LookupError:
                return self.send(503, {'error': '还没有能用的节点。等节点可用后，请在 App 里重试。'})
            return self.send(200, content, f'{"application/json" if r.endswith("json") else "text/plain"}; charset=utf-8')
        if r in ('sub.yaml', 'nodes.yaml'):
            who, token, _ = self.download
            live, listing = self.live_list(), r == 'nodes.yaml'
            query = self.path.partition('?')[2].split('&')
            # 只读节点的 App 才精简。旧 Clash 链接也会用 full=1，Stash 和 v2rayN 的旧链接也认得分组，手选的低延迟和中转要留着。
            agent = self.headers.get('User-Agent', '')
            portable = 'download=1' not in query and ('full=1' in query and 'app=other' in query
                                                      or bool(OTHER_APPS.search(agent)) and not GROUP_APPS.search(agent))
            try:
                if who == 'f':
                    content = friend_download(token, live, listing, portable=portable, base=self.base)
                else:
                    content = self.mine(lambda: list_yaml(owner_list()) if listing else clash_yaml(live=live, require_nodes=True, portable=portable, base=self.base))
            except PermissionError:
                return self.send(404, {'error': 'not found'})
            except LookupError:
                return self.send(503, {'error': '还没有能用的节点。等节点可用后，请在 App 里重试。'})
            if listing:
                if who == 's':
                    state['list_taken'] = int(time.time())
                return self.send(200, content, 'text/yaml; charset=utf-8')
            fast = 'fast' in kinds_in_use()
            if who == 's' and setting('sub_fast') is not fast:
                with suppress(sqlite3.Error):       # 磁盘满了记不下来，订阅照样给
                    set_setting('sub_fast', fast)
            saved = 'download' in self.path.partition('?')[2]
            return self.send(200, content, 'text/yaml; charset=utf-8', extra_headers={
                'Content-Disposition': f'{"attachment" if saved else "inline"}; filename="URNode{".yaml" if saved else ""}"',
                'Profile-Title': 'URNode', 'Profile-Update-Interval': '24' if live else '1',
                'Profile-Web-Page-Url': self.base + '/'})
        return self.send(404, {'error': 'not found'})

    do_HEAD = do_GET        # Clash 核心用 HEAD 来测控制台通不通

    def do_POST(self):
        r = self.route()
        if r is None:
            return self.send(404, {'error': 'not found'})
        # 不挑网址：口令对了，用哪个网址打开都行。别的网站发来的一律不收
        site = self.headers.get('Sec-Fetch-Site')
        stranger = 'Origin' in self.headers and not self.page and site != 'same-origin'
        if r == 'forbidden' or site in ('cross-site', 'same-site') or stranger or self.headers.get_content_type() != 'application/json':
            if r == 'api/auth/login' and stranger and site is None:
                return self.send(403, {'error': '反代没把网址原样传过来，所以没让登录。请换成 https 打开，或者在 Nginx 里加一行 proxy_set_header Host $http_host;'})
            return self.send(403, {'error': '无权访问'})
        try:
            n = int(self.headers.get('Content-Length') or 0)
            if not 0 <= n <= (4_000_000 if r == 'api/restore' else 65536):
                raise ValueError
            payload = self.rfile.read(n)
            if len(payload) != n:
                raise ValueError
            body = json.loads(payload) if n else {}
            if not isinstance(body, dict):
                raise ValueError
            check_json(body)
        except (TypeError, ValueError, RecursionError):
            return self.send(400, {'ok': False, 'message': '请求格式错误，请检查内容是否完整再重试'})
        if r == 'api/auth/login':
            ip = self.client_ip()
            attempt = reserve_login(ip)
            if attempt is None:
                return self.send(429, {'message':'尝试过多，请 5 分钟后再试'}, extra_headers={'Retry-After':'300'})
            session = authenticate(body)
            if not session:
                return self.send(401, {'message':'账号或口令错误'})
            release_login(ip, attempt)
            if body.get('username', '').strip().lower() in ('', 'admin'):
                self.remember()
            return self.send(200, {'ok':True}, extra_headers=self.session_header(session))
        if r == 'api/auth/logout':
            if self.identity:
                with db() as c:
                    c.execute('delete from sessions where digest=?', (self.identity['digest'],))
            return self.send(200, {'ok':True}, extra_headers=self.session_header())
        try:
            if r == 'api/auth/password':
                session = change_admin_password(body.get('password'))
                return self.send(200, {'ok':True}, extra_headers=self.session_header(session))
            if r == 'api/friends':
                friend = update_portal_friend(body, self.base)
                return self.send(200, {'ok':True,'friend':friend})
            if r == 'api/portal/selection':
                with lock:
                    seen = portal_state(self.identity, self.base, body)
                return self.send(200, seen)
        except sqlite3.IntegrityError:
            return self.send(400, {'message':'账号已存在'})
        except ValueError as e:
            return self.send(400, {'message':str(e)})
        except LookupError:
            return self.send(403, {'message':'登录已失效'})
        if r in ('api/backup', 'api/restore'):
            ip = self.client_ip()
            attempt = reserve_login(ip)
            if attempt is None:
                return self.send(429, {'message': '尝试过多，请 5 分钟后再试'}, extra_headers={'Retry-After': '300'})
            password = body.get('password')
            if not isinstance(password, str) or not is_admin_password(password, setting('admin_pass_hash')):
                return self.send(400, {'ok': False, 'message': '登录口令不对'})
            release_login(ip, attempt)
            if r == 'api/backup':
                try:
                    backup = export_backup()
                except AccountInputError as e:
                    return self.send(500, {'ok': False, 'message': str(e)})
                except (OSError, sqlite3.Error, ValueError):
                    return self.send(500, {'ok': False, 'message': '备份失败。请检查数据目录的空间和读写权限再试'})
                return self.send(200, {'ok': True, 'backup': backup})
            try:
                count = restore_backup(body.get('backup'), body.get('replace') is True)
            except AccountInputError as e:
                return self.send(400, {'ok': False, 'message': str(e)})
            except (OSError, sqlite3.Error):
                return self.send(500, {'ok': False, 'message': '写入失败，请检查数据目录的空间和权限'})
            threading.Thread(target=probe_all, daemon=True).start()
            return self.send(200, {'ok': True, 'message': f'已恢复 {count} 个账号，正在逐个检查'})
        acct = body.get('account')
        if acct is not None and not isinstance(acct, str):
            return self.send(400, {'ok': False, 'message': '账号名格式错误'})
        known = {a['account'] for a in all_accounts()}
        if r == 'api/friend-sub':
            try:
                return self.send(200, update_friend(body, known, self.base))
            except ValueError as e:
                return self.send(400, {'ok': False, 'message': str(e)})
        if r == 'api/sub-reset':
            with _token_lock:
                tok = _token('sub_token', rotate=True)
            return self.send(200, {'ok': True, 'url': f'{self.base}/s/{tok}/sub.yaml',
                                    'message': '本人订阅链接已重置，旧链接已失效'})
        if r == 'api/custom-rules':
            try:
                act = body.get('action')
                if act not in ('add', 'delete'):
                    raise ValueError('不支持的操作')
                dom = normalize_domain(body.get('domain'))
                with lock:  # 两个窗口一起保存，后一个也要看到前一个刚写好的名单
                    updated = [x for x in get_custom_rules() if x['domain'] != dom]
                    if act == 'add':
                        tgt = body.get('target', 'AI')
                        if tgt not in CUSTOM_RULE_TARGETS:
                            raise ValueError('无效目标策略组')
                        if len(updated) >= 100:
                            raise ValueError('自定义规则最多 100 条')
                        updated.append({'domain': dom, 'target': tgt})
                        msg = f'已添加 {dom} → {tgt}，更新订阅后生效'
                    else:
                        msg = f'已移除 {dom}'
                    set_setting('custom_rules', updated)
                return self.send(200, {'ok': True, 'custom_rules': updated, 'message': msg})
            except ValueError as e:
                return self.send(400, {'ok': False, 'message': str(e)})
        if r == 'api/redraw-batch':
            queued, skipped = [], []
            for a in all_accounts():
                acct = a['account']
                if protected(acct):
                    skipped.append(acct)
                    continue
                with lock:
                    p = proxies_mem.get(acct) or {}
                    busy_flag = acct in state['redrawing']
                if busy_flag:
                    continue
                rs = live_samples(acct, p)
                st, _, _ = judge(acct, rs)
                if st == 'ok' and p:
                    continue
                try:
                    schedule_redraw(acct, '批量修复', 'auto')
                    queued.append(acct)
                except (ValueError, RuntimeError):
                    skipped.append(acct)
            return self.send(200, {'ok': True, 'queued': queued, 'skipped': skipped,
                                    'message': f'开始重抽 {len(queued)} 个坏掉的节点' if queued else '没有需要重抽的，都好着'})
        if r == 'api/servers':
            try:
                act = body.get('action')
                if act == 'check':
                    check_node_cert()
                    check_komari()
                    check_servers_health()
                    return self.send(200, {'ok': True, 'message': '检查完了'})
                with lock:
                    if act == 'reset':
                        cur = [dict(s) for s in SERVERS]
                        msg = '已清空'
                    else:
                        cur = get_servers()
                        sid = str(body.get('id') or '').strip()
                        if act == 'add':
                            if len(cur) >= 50:
                                raise ValueError('服务器数量已达上限')
                            srv = normalize_server(body)
                            while any(x['id'] == srv['id'] for x in cur):
                                srv['id'] = 'srv-' + pysecrets.token_hex(4)
                            cur.append(srv)
                            msg = f'已添加服务器 {srv["name"]}'
                        elif act == 'edit':
                            idx = next((i for i, x in enumerate(cur) if x['id'] == sid), None)
                            if idx is None:
                                raise ValueError('服务器不存在')
                            cur[idx] = normalize_server(body, cur[idx])
                            cur[idx]['id'] = sid
                            msg = f'已保存 {cur[idx]["name"]}'
                        elif act == 'delete':
                            cur = [x for x in cur if x['id'] != sid]
                            msg = '已移除服务器记录'
                        else:
                            raise ValueError('不支持的服务器操作')
                    set_setting('servers', cur)
                return self.send(200, {'ok': True, 'message': msg, **({'servers': cur} if act != 'reset' else {})})
            except ValueError as e:
                return self.send(400, {'ok': False, 'message': str(e)})
        if r in ('api/redraw', 'api/slot', 'api/add-account') and acct and acct.strip() in LOCKED:
            return self.send(403, {'ok': False, 'message': '这个节点永久保留，不能换'})
        if r == 'api/relay':
            try:
                with lock:
                    if body.get('clear') is True:
                        save_relays([])
                        set_setting('airport', None)
                        message = '不走中转了，在 App 里更新一次订阅'
                    elif re.match('https?://', str(body.get('uri')).strip(), re.I):
                        link = body['uri'].strip()
                        if not re.fullmatch(r'https?://[\w.-]+(:\d+)?/[!-~]{1,1900}', link, re.I | re.A):
                            raise ValueError
                        set_setting('airport', link)
                        message = '机场接好了：手机先走机场，再到家宽，用的是机场的流量。在 App 里更新一次订阅就生效'
                    else:
                        node = parse_relay_uri(body.get('uri'))
                        relays = [x for x in load_relays() if x.get('name') != node['name']]
                        save_relays([node, *relays])
                        message = f'前置中转 {node["name"]} 接好了，在 App 里更新一次订阅就生效'
                return self.send(200, {'ok': True, 'message': message})
            except (ValueError, TypeError, AttributeError, OSError):
                return self.send(400, {'ok': False, 'message': '链接认不出来，看看是不是没复制全'})
        if r == 'api/add-account':
            try:
                msg = add_or_update_account(acct, body.get('auth_code'), body.get('api_key'),
                                            body.get('email', ''), body.get('slot', 'east'), body.get('kind', 'home'),
                                            body.get('isp', ''), body.get('rekey') is True)
                return self.send(200, {'ok': True, 'message': msg})
            except AccountInputError as e:
                return self.send(400, {'ok': False, 'message': str(e)})
            except Exception:
                return self.send(400, {'ok': False, 'message': '没接上。请检查服务器的网络和数据目录，稍后再试'})
        if acct and acct not in known:
            return self.send(400, {'ok': False, 'message': '未知账号'})
        if r == 'api/verify-ip':
            try:
                ip = update_verification(body)
            except ValueError as e:
                return self.send(400, {'ok': False, 'message': str(e)})
            if acct:
                threading.Thread(target=probe_account, args=(acct,), daemon=True).start()
            return self.send(200, {'ok': True, 'ip': ip, 'deleted': body.get('delete', False)})
        if r == 'api/probe':
            threading.Thread(target=lambda: probe_all(acct) and acct and check_sites(acct), daemon=True).start()
            return self.send(200, {'ok': True})
        if r in ('api/redraw', 'api/slot'):
            if not acct:
                return self.send(400, {'ok': False, 'message': '缺 account'})
            target = body.get('target', 'auto') if r == 'api/redraw' else 'auto'
            if (not isinstance(target, str) or target not in VALID_TARGETS
                    or body.get('kind') not in (None, *KINDS)
                    or any(k in body and type(body[k]) is not bool for k in ('save_slot','redraw_now'))):
                return self.send(400, {'ok': False, 'message': '未知目标地区或参数无效'})
            slot = body.get('slot') if r == 'api/slot' else (
                TARGET_TO_SLOT.get(target) if body.get('save_slot', True) else None)
            if r == 'api/slot' and (not isinstance(slot, str) or slot not in SLOT_LABEL or slot == 'hawaii_locked'):
                return self.send(400, {'ok': False, 'message': '没有这个地区'})
            try:
                if r == 'api/redraw' or body.get('redraw_now'):
                    was = acct in state['redrawing']
                    schedule_redraw(acct, '手动' if r == 'api/redraw' else '切槽位', target, slot,
                                    body.get('kind'), body.get('isp'))
                    where = SLOT_SHORT.get(account_slot(acct), '') + ('低延迟' if account_kind(acct) == 'fast' else '家宽')
                    msg = f'换成{where}了，马上开始抽' if was else f'开始抽{where}，抽到为止'
                else:
                    set_account_slot(acct, slot)
                    msg = '地区改好了，下次按这个抽'
            except (ValueError, RuntimeError) as e:
                return self.send(409, {'ok': False, 'message': str(e)})
            return self.send(200, {'ok': True, 'slot': slot, 'message': msg})
        if r == 'api/stop':
            if not acct:
                return self.send(400, {'ok': False, 'message': '缺 account'})
            try:
                stop_redraw(acct)
            except ValueError as e:
                return self.send(409, {'ok': False, 'message': str(e)})
            return self.send(200, {'ok': True, 'message': '停了。想接着抽，点「接着抽」'})
        if r == 'api/remove-account':
            if not acct:
                return self.send(400, {'ok': False, 'message': '缺 account'})
            try:
                remove_account(acct)
            except AccountInputError as e:
                return self.send(409, {'ok': False, 'message': str(e)})
            return self.send(200, {'ok': True, 'message': f'{acct} 移除了'})
        if r == 'api/pin':
            if not acct:
                return self.send(400, {'ok': False, 'message': '缺 account'})
            if acct in LOCKED:
                return self.send(403, {'ok': False, 'message': '该节点已永久锁定'})
            if type(body.get('pinned')) is not bool:
                return self.send(400, {'ok': False, 'message': '缺少 pinned 参数'})
            try:
                set_pinned(acct, body['pinned'])
            except ValueError as e:
                return self.send(409, {'ok': False, 'message': str(e)})
            return self.send(200, {'ok': True, 'pinned': bool(body.get('pinned'))})
        if r == 'api/notify':
            try:
                if body.get('clear') is True:
                    set_setting('notify', None)
                    return self.send(200, {'ok': True, 'message': '已关闭通知'})
                save_notify(body.get('kind'), body.get('value'))
                return self.send(200, {'ok': True, 'message': '测试通知已发出，请查收'})
            except NotifyError as e:
                return self.send(400, {'ok': False, 'message': str(e)})
        if r == 'api/settings':
            flags = ('auto_redraw', 'block_udp', 'use_header_auth', 'second_check', 'update_check', 'share_stats')
            if any(k in body and type(body[k]) is not bool for k in flags):
                return self.send(400, {'ok': False, 'message': '开关必须使用布尔值'})
            if 'komari_url' in body and not isinstance(body['komari_url'], str):
                return self.send(400, {'ok': False, 'message': 'URL 格式错误'})
            for k in flags:
                if k in body:
                    set_setting(k, body[k])
            if 'komari_url' in body:
                u = body['komari_url'].strip()
                if u.startswith(('http://', 'https://')):
                    set_setting('komari_url', u)
                    threading.Thread(target=check_komari, daemon=True).start()
            return self.send(200, {'ok': True})
        return self.send(404, {'error': 'not found'})


if __name__ == '__main__':
    os.umask(0o077)
    os.makedirs(BASE, exist_ok=True)
    init_db()
    bootstrap_password(os.environ.pop('URNODE_PASSWORD', ''))
    first_key = os.environ.pop('URNODE_API_KEY', '').strip()
    state['setup_busy'] = needs_first_key(first_key)
    first_choice = parse_choice(os.environ.get('URNODE_REGION', ''), os.environ.get('URNODE_KIND', ''))
    web_token()
    sub_token()
    friend_token()
    # The scheduler refreshes proxies immediately. Bind first, before any upstream operations.
    server = ThreadingHTTPServer((os.environ.get('URNODE_BIND', '127.0.0.1'), PORT), H)
    if PROXY_PORT:
        serve_gate(os.environ.get('URNODE_BIND', '127.0.0.1'), PROXY_PORT)
    threading.Thread(target=redraw_worker, name='auto-redraw', daemon=True).start()
    threading.Thread(target=scheduler, name='keepalive', daemon=True).start()
    threading.Thread(target=bootstrap_account, args=(first_key, *first_choice), daemon=True).start()
    log('listening', PORT)
    try:
        server.serve_forever()
    except KeyboardInterrupt:       # 停容器、按 Ctrl-C 都走这里，不是出错
        log('stopped')
        os._exit(0)                 # 正常退出要等后台那几个检查做完，停容器会卡上十几秒
