const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const session = require('express-session');
const fs = require('fs');
const path = require('path');
const axios = require('axios');
const UAParser = require('ua-parser-js'); 
const multer = require('multer');

const app = express();
const PORT = process.env.PORT || 3000;

// ===== 数据目录初始化 =====
const DATA_DIR = path.join(__dirname, 'data');
const CONFIG_FILE = path.join(DATA_DIR, 'config.json');
const LOG_FILE = path.join(DATA_DIR, 'ip_log.json');
const BLOCKED_FILE = path.join(DATA_DIR, 'blocked.json');
const WHITELIST_FILE = path.join(DATA_DIR, 'whitelist.json');
const COMPLAINTS_FILE = path.join(DATA_DIR, 'complaints.json');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR);
if (!fs.existsSync(CONFIG_FILE)) {
    fs.writeFileSync(CONFIG_FILE, JSON.stringify({
        url: 'https://example.com/main',
        fallbackUrl: 'https://example.com/fallback',
        ipQueryEnabled: true,
        cSegmentLimitEnabled: false 
    }));
}
if (!fs.existsSync(LOG_FILE)) fs.writeFileSync(LOG_FILE, JSON.stringify([]));
if (!fs.existsSync(BLOCKED_FILE)) {
    fs.writeFileSync(BLOCKED_FILE, JSON.stringify({ ips: [], cities: [], provinces: [] }));
}
if (!fs.existsSync(WHITELIST_FILE)) {
    fs.writeFileSync(WHITELIST_FILE, JSON.stringify({ ips: [], cities: [], provinces: [] }));
}
if (!fs.existsSync(COMPLAINTS_FILE)) fs.writeFileSync(COMPLAINTS_FILE, JSON.stringify([]));

// ===== 工具函数 =====
function getConfig() {
    const config = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf-8'));
    return {
        url: config.url || 'https://example.com/main',
        fallbackUrl: config.fallbackUrl || 'https://example.com/fallback',
        ipQueryEnabled: config.ipQueryEnabled !== undefined ? config.ipQueryEnabled : true,
        cSegmentLimitEnabled: config.cSegmentLimitEnabled !== undefined ? config.cSegmentLimitEnabled : false
    };
}
function saveConfig(config) {
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2));
}
function getLogs() {
    try {
        return JSON.parse(fs.readFileSync(LOG_FILE, 'utf-8'));
    } catch (e) {
        return [];
    }
}
function saveLogs(logs) {
    try {
        fs.writeFileSync(LOG_FILE, JSON.stringify(logs, null, 2));
    } catch (e) {
        console.error('写入日志失败', e);
    }
}
function getBlocked() {
    return JSON.parse(fs.readFileSync(BLOCKED_FILE, 'utf-8'));
}
function saveBlocked(blocked) {
    fs.writeFileSync(BLOCKED_FILE, JSON.stringify(blocked, null, 2));
}
function getWhitelist() {
    return JSON.parse(fs.readFileSync(WHITELIST_FILE, 'utf-8'));
}
function saveWhitelist(whitelist) {
    fs.writeFileSync(WHITELIST_FILE, JSON.stringify(whitelist, null, 2));
}
function getComplaints() {
    return JSON.parse(fs.readFileSync(COMPLAINTS_FILE, 'utf-8'));
}
function saveComplaints(complaints) {
    fs.writeFileSync(COMPLAINTS_FILE, JSON.stringify(complaints, null, 2));
}

function getIPv4(ip) {
    if (ip.startsWith('::ffff:')) return ip.substring(7);
    return ip;
}
function normalizeRegion(str) {
    if (!str) return '';
    let s = str.trim();
    const suffixes = ['省', '市', '自治区', '特别行政区', '自治州', '盟', '地区', '区', '县', '旗', '自治县', '自治旗', '林区', '特区'];
    for (let suf of suffixes) {
        if (s.endsWith(suf)) {
            s = s.slice(0, -suf.length);
            break;
        }
    }
    return s.trim();
}
function isMatched(list, target) {
    const normalizedTarget = normalizeRegion(target);
    return list.some(item => {
        const normalizedItem = normalizeRegion(item);
        return normalizedTarget === normalizedItem ||
               normalizedTarget.includes(normalizedItem) ||
               normalizedItem.includes(normalizedTarget);
    });
}

// 获取北京时间当天的日期字符串 YYYY-MM-DD
function getBeijingDateString() {
    return new Date().toLocaleDateString('zh-CN', { timeZone: 'Asia/Shanghai' }).replace(/\//g, '-');
}

// ===== 同C段防刷判断逻辑 =====
function checkCSegmentLimit(ipv4) {
    const config = getConfig();
    if (!config.cSegmentLimitEnabled) return false; 

    const currentC = ipv4.split('.').slice(0, 3).join('.');
    const today = getBeijingDateString();
    const logs = getLogs();

    const todayVisits = logs.filter(l => {
        if (l.action !== 'visit') return false;
        const logDate = new Date(l.time).toLocaleDateString('zh-CN', { timeZone: 'Asia/Shanghai' }).replace(/\//g, '-');
        if (logDate !== today) return false;
        return l.ip.startsWith(currentC + '.');
    });

    if (todayVisits.length === 0) return false;

    const firstAllowedIp = todayVisits[0].ip;
    if (firstAllowedIp === ipv4) return false;
    
    console.log(`[C段防刷] 拦截 IP: ${ipv4}, 因为今天 C 段 ${currentC} 已经有 IP: ${firstAllowedIp} 进入了`);
    return true;
}

// ===== 免费定位接口 =====
async function getGeoInfo(ip) {
    const ipv4 = getIPv4(ip);
    try {
        const url = `http://ip-api.com/json/${ipv4}?fields=country,regionName,city&lang=zh-CN`;
        const response = await axios.get(url, { timeout: 3000 });
        if (response.data && response.data.status !== 'fail') {
            return {
                country: response.data.country || '未知',
                region: response.data.regionName || '未知',
                city: response.data.city || '未知'
            };
        }
        return { country: '未知', region: '未知', city: '未知' };
    } catch (e) {
        return { country: '未知', region: '未知', city: '未知' };
    }
}

// ===== 统一屏蔽判断函数 =====
function isBlocked(ip, geo, blockedList, whitelist) {
    const ipv4 = getIPv4(ip);
    
    // 1. 白名单直接放行
    if (whitelist.ips.includes(ipv4)) return false;
    const wlCityMatch = isMatched(whitelist.cities, geo.city);
    const wlProvinceMatch = isMatched(whitelist.provinces, geo.region);
    if (wlCityMatch || wlProvinceMatch) return false;

    // 2. C段防刷拦截
    if (checkCSegmentLimit(ipv4)) return true;

    // 3. 黑名单拦截
    const cityMatch = isMatched(blockedList.cities, geo.city);
    const provinceMatch = isMatched(blockedList.provinces, geo.region);
    if (blockedList.ips.includes(ipv4) || cityMatch || provinceMatch) return true;

    return false;
}

// ===== 记录IP日志 =====
async function logIP(ip, action, req) {
    try {
        if (req && req.path && req.path.startsWith('/admin')) return;
        const config = getConfig();
        if (!config.ipQueryEnabled) return;

        const logs = getLogs();
        const now = new Date().toISOString();
        const ipv4 = getIPv4(ip);
        const geo = await getGeoInfo(ipv4);
        const blockedList = getBlocked();
        const whitelist = getWhitelist();

        let device = '未知';
        if (req) {
            const uaString = req.headers['user-agent'] || '';
            const parser = new UAParser(uaString);
            const os = parser.getOS();
            const deviceInfo = parser.getDevice();
            const browser = parser.getBrowser();
            
            const osStr = os.name ? `${os.name} ${os.version || ''}`.trim() : '未知系统';
            const devStr = deviceInfo.model ? ` (${deviceInfo.vendor || ''} ${deviceInfo.model})`.trim() : (deviceInfo.type ? ` (${deviceInfo.type})` : '');
            const browStr = browser.name ? browser.name : '未知浏览器';
            device = `${osStr}${devStr} / ${browStr}`;
        }

        const finalBlocked = isBlocked(ipv4, geo, blockedList, whitelist);

        logs.push({
            ip: ipv4,
            action: action,
            time: now,
            country: geo.country,
            region: geo.region,
            city: geo.city,
            device: device,
            blocked: finalBlocked
        });
        saveLogs(logs);
    } catch (err) {
        console.error('记录日志异常:', err);
    }
}

function getClientIP(req) {
    const headers = ['cf-connecting-ip', 'x-forwarded-for', 'x-real-ip', 'true-client-ip', 'x-client-ip'];
    for (let h of headers) {
        const val = req.headers[h];
        if (val) {
            const ips = val.split(',').map(v => v.trim());
            if (ips.length > 0) return ips[0];
        }
    }
    return req.connection.remoteAddress || req.ip || '0.0.0.0';
}

// ===== 中间件 =====
app.use(cors());
app.use(bodyParser.json({ limit: '10mb' }));

// 严格限定：只记录根路径 /
app.use(async (req, res, next) => {
    if (req.method === 'GET' && req.path === '/') {
        const ip = getClientIP(req);
        await logIP(ip, 'visit', req);
    }
    next();
});

app.get('/complaint', (req, res) => {
    const filePath = path.join(__dirname, 'public', 'complaint.html');
    if (fs.existsSync(filePath)) res.sendFile(filePath);
    else res.status(404).send('投诉页面不存在');
});

app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
    secret: 'my-secret-key-2024',
    resave: false,
    saveUninitialized: true,
    cookie: { secure: false }
}));

const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        const uploadDir = path.join(__dirname, 'uploads');
        if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
        cb(null, uploadDir);
    },
    filename: function (req, file, cb) {
        const unique = Date.now() + '-' + Math.round(Math.random() * 1E9);
        cb(null, unique + '-' + file.originalname);
    }
});
const upload = multer({ storage: storage, limits: { fileSize: 2 * 1024 * 1024 } });
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// ============================================
// 公开 API
// ============================================

app.get('/api/config', async (req, res) => {
    const config = getConfig();
    if (!config.ipQueryEnabled) {
        return res.json({ url: config.url, fallbackUrl: config.fallbackUrl, blocked: false, ipQueryEnabled: false });
    }

    const ip = getClientIP(req);
    const ipv4 = getIPv4(ip);
    const geo = await getGeoInfo(ipv4);
    const blockedList = getBlocked();
    const whitelist = getWhitelist();

    const isBlockedResult = isBlocked(ipv4, geo, blockedList, whitelist);

    res.json({
        url: config.url,
        fallbackUrl: config.fallbackUrl,
        blocked: isBlockedResult,
        ipQueryEnabled: true
    });
});

app.post('/api/complaint', upload.single('image'), (req, res) => {
    const complaint = {
        id: Date.now(),
        text: req.body.text || '',
        contact: req.body.contact || '',
        image: req.file ? `/uploads/${req.file.filename}` : null,
        createdAt: new Date().toISOString()
    };
    const complaints = getComplaints();
    complaints.push(complaint);
    saveComplaints(complaints);
    res.json({ success: true, message: '投诉提交成功' });
});

// ============================================
// 管理后台
// ============================================

app.post('/admin/login', (req, res) => {
    if (req.body.password === '123456') {
        req.session.loggedIn = true;
        res.json({ success: true });
    } else {
        res.status(401).json({ success: false, message: '密码错误' });
    }
});
app.post('/admin/logout', (req, res) => { req.session.destroy(); res.json({ success: true }); });
app.get('/admin/check', (req, res) => { res.json({ loggedIn: !!req.session.loggedIn }); });

function requireLogin(req, res, next) {
    if (req.session.loggedIn) next();
    else res.status(401).json({ success: false, message: '请先登录' });
}

app.get('/api/config', requireLogin, (req, res) => res.json(getConfig()));
app.post('/api/config', requireLogin, (req, res) => {
    const { url, fallbackUrl, ipQueryEnabled, cSegmentLimitEnabled } = req.body;
    const config = getConfig();
    if (url !== undefined) config.url = url;
    if (fallbackUrl !== undefined) config.fallbackUrl = fallbackUrl;
    if (ipQueryEnabled !== undefined) config.ipQueryEnabled = ipQueryEnabled;
    if (cSegmentLimitEnabled !== undefined) config.cSegmentLimitEnabled = cSegmentLimitEnabled;
    saveConfig(config);
    res.json({ success: true });
});

app.get('/api/blocked', requireLogin, (req, res) => res.json(getBlocked()));
app.post('/api/blocked', requireLogin, (req, res) => {
    const { type, value } = req.body;
    const blocked = getBlocked();
    if (type === 'ip' && !blocked.ips.includes(value)) blocked.ips.push(value);
    if (type === 'city' && !blocked.cities.includes(value)) blocked.cities.push(value);
    if (type === 'province' && !blocked.provinces.includes(value)) blocked.provinces.push(value);
    saveBlocked(blocked);
    res.json({ success: true });
});
app.delete('/api/blocked/:type/:value', requireLogin, (req, res) => {
    const { type, value } = req.params;
    const blocked = getBlocked();
    if (type === 'ip') blocked.ips = blocked.ips.filter(i => i !== value);
    if (type === 'city') blocked.cities = blocked.cities.filter(i => i !== value);
    if (type === 'province') blocked.provinces = blocked.provinces.filter(i => i !== value);
    saveBlocked(blocked);
    res.json({ success: true });
});

app.get('/api/whitelist', requireLogin, (req, res) => res.json(getWhitelist()));
app.post('/api/whitelist', requireLogin, (req, res) => {
    const { type, value } = req.body;
    const whitelist = getWhitelist();
    if (type === 'ip' && !whitelist.ips.includes(value)) whitelist.ips.push(value);
    if (type === 'city' && !whitelist.cities.includes(value)) whitelist.cities.push(value);
    if (type === 'province' && !whitelist.provinces.includes(value)) whitelist.provinces.push(value);
    saveWhitelist(whitelist);
    res.json({ success: true });
});
app.delete('/api/whitelist/:type/:value', requireLogin, (req, res) => {
    const { type, value } = req.params;
    const whitelist = getWhitelist();
    if (type === 'ip') whitelist.ips = whitelist.ips.filter(i => i !== value);
    if (type === 'city') whitelist.cities = whitelist.cities.filter(i => i !== value);
    if (type === 'province') whitelist.provinces = whitelist.provinces.filter(i => i !== value);
    saveWhitelist(whitelist);
    res.json({ success: true });
});

app.get('/api/complaints', requireLogin, (req, res) => res.json(getComplaints()));

app.get('/api/visitors/:type', requireLogin, (req, res) => {
    const logs = getLogs().filter(l => l.action === 'visit');
    const map = {};
    logs.forEach(entry => {
        const ip = entry.ip;
        if (!map[ip]) {
            map[ip] = {
                ip, country: entry.country, region: entry.region, city: entry.city,
                device: entry.device || '未知', firstTime: entry.time, lastTime: entry.time,
                count: 0, blocked: entry.blocked
            };
        }
        const item = map[ip];
        item.count++;
        if (entry.time < item.firstTime) item.firstTime = entry.time;
        if (entry.time > item.lastTime) item.lastTime = entry.time;
        if (entry.blocked !== undefined) item.blocked = entry.blocked;
    });
    const result = Object.values(map).filter(item => req.params.type === 'blocked' ? item.blocked : !item.blocked);
    result.sort((a, b) => new Date(b.lastTime) - new Date(a.lastTime));
    res.json(result);
});

app.get('/api/stats', requireLogin, (req, res) => {
    const logs = getLogs().filter(l => l.action === 'visit');
    const today = getBeijingDateString();
    const todayLogs = logs.filter(l => new Date(l.time).toLocaleDateString('zh-CN', { timeZone: 'Asia/Shanghai' }).replace(/\//g, '-') === today);
    const ipMap = {};
    todayLogs.forEach(entry => {
        if (!ipMap[entry.ip]) ipMap[entry.ip] = { blocked: entry.blocked };
    });
    let blockedCount = 0, unblockedCount = 0;
    Object.values(ipMap).forEach(item => {
        if (item.blocked) blockedCount++;
        else unblockedCount++;
    });
    res.json({ total: Object.keys(ipMap).length, blocked: blockedCount, unblocked: unblockedCount });
});

// ============================================
// 管理后台页面 UI (极简版，只留页面1)
// ============================================
app.get('/admin', (req, res) => {
    if (!req.session.loggedIn) {
        return res.send(`<html><body style="text-align:center;padding:50px;"><h2>管理员登录</h2><input id="pwd" type="password" placeholder="密码" style="padding:5px;margin-right:5px;"/><button onclick="login()" style="padding:5px 10px;">登录</button><script>function login(){fetch('/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('pwd').value})}).then(r=>r.json()).then(d=>{if(d.success)location.reload();else alert('密码错误')})}</script></body></html>`);
    }
    res.send(`
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>管理后台</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, sans-serif; background: #f0f2f5; padding: 12px; max-width: 1200px; margin: 0 auto; }
        h2 { font-size: 20px; margin-bottom: 12px; }
        .card { background: #fff; border-radius: 8px; padding: 12px 14px; box-shadow: 0 1px 4px rgba(0,0,0,0.06); margin-bottom: 12px; }
        .card h3 { font-size: 15px; margin-bottom: 8px; color: #1a3a5c; }
        .btn { background: #1a3a6a; color: #fff; border: none; border-radius: 20px; padding: 4px 14px; cursor: pointer; font-size: 13px; }
        .btn-danger { background: #e74c3c; }
        .btn-sm { padding: 2px 10px; font-size: 12px; }
        input[type="text"], select { padding: 4px 8px; border: 1px solid #ddd; border-radius: 4px; font-size: 13px; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(100px, 1fr)); gap: 8px; }
        .stat-item { background: #f5f7fa; padding: 8px; border-radius: 6px; text-align: center; }
        .stat-item .number { font-size: 22px; font-weight: 700; color: #1a3a6a; }
        .stat-item .label { font-size: 12px; color: #6b7a8f; }
        .log-table { width: 100%; border-collapse: collapse; font-size: 13px; }
        .log-table th, .log-table td { padding: 4px 8px; border-bottom: 1px solid #eee; text-align: left; }
        .log-table th { background: #f5f7fa; font-weight: 600; font-size: 12px; }
        .scrollable { max-height: 400px; overflow-y: auto; }
        .blocked-item, .whitelist-item { display: inline-block; background: #f5f7fa; padding: 2px 10px; border-radius: 12px; margin: 2px 4px 2px 0; font-size: 12px; }
        .del { cursor: pointer; color: #e74c3c; margin-left: 4px; font-weight: bold; }
        .config-row { display: flex; gap: 6px; align-items: center; margin-bottom: 4px; }
        .config-row label { width: 70px; font-size: 13px; }
        .config-row input { flex: 1; }
        .flex-row { display: flex; gap: 12px; flex-wrap: wrap; }
        .flex-row .card { flex: 1; min-width: 200px; }
        .toggle-container { display: flex; align-items: center; gap: 10px; margin-top: 6px; margin-bottom: 10px;}
        .toggle { position: relative; width: 48px; height: 26px; background: #ccc; border-radius: 13px; cursor: pointer; transition: background 0.3s; }
        .toggle.active { background: #1a3a6a; }
        .toggle .slider { position: absolute; top: 3px; left: 3px; width: 20px; height: 20px; background: #fff; border-radius: 50%; transition: transform 0.3s; }
        .toggle.active .slider { transform: translateX(22px); }
        .config-section { border: 1px solid #e9ecef; border-radius: 8px; padding: 10px; margin-bottom: 10px; }
    </style>
</head>
<body>
<div>
    <div class="card" style="display:flex; justify-content:space-between; align-items:center;">
        <h2 style="margin:0;">📋 活码管理后台</h2>
        <button class="btn btn-danger" onclick="fetch('/admin/logout',{method:'POST'}).then(()=>location.reload())">退出登录</button>
    </div>

    <div class="card">
        <h3>📊 今日统计</h3>
        <div class="stats-grid">
            <div class="stat-item"><div class="number" id="totalVisits">0</div><div class="label">总访客</div></div>
            <div class="stat-item"><div class="number" id="blockedVisits">0</div><div class="label">已屏蔽</div></div>
            <div class="stat-item"><div class="number" id="unblockedVisits">0</div><div class="label">未屏蔽</div></div>
        </div>
    </div>

    <div class="card">
        <h3>⚙️ 系统控制</h3>
        <div class="toggle-container">
            <div class="toggle" id="ipToggle" onclick="toggleSwitch('ipQueryEnabled', 'ipToggle')"><div class="slider"></div></div>
            <span>启用 IP 定位与屏蔽</span>
            <span id="ipStatus" style="font-size:13px;color:#888;"></span>
        </div>
        <div class="toggle-container">
            <div class="toggle" id="cSegToggle" onclick="toggleSwitch('cSegmentLimitEnabled', 'cSegToggle')"><div class="slider"></div></div>
            <span>启用同C段防刷 (同网段一天只能进一个IP)</span>
            <span id="cSegStatus" style="font-size:13px;color:#888;"></span>
        </div>
    </div>

    <div class="card">
        <h3>🔗 页面配置</h3>
        <div class="config-section">
            <div class="config-row"><label>主链接：</label><input type="text" id="urlInput" /></div>
            <div class="config-row"><label>备用链接：</label><input type="text" id="fallbackUrlInput" /></div>
            <button class="btn btn-sm" onclick="saveConfig()">保存链接</button><span id="status1" style="margin-left:10px;font-size:13px;"></span>
        </div>
    </div>

    <div class="flex-row">
        <div class="card">
            <h3>🚫 屏蔽管理</h3>
            <div style="display:flex; gap:6px; margin-bottom:8px;">
                <input type="text" id="blockInput" placeholder="IP/城市/省份" />
                <select id="blockType"><option value="ip">IP</option><option value="city">城市</option><option value="province">省份</option></select>
                <button class="btn btn-sm" onclick="addList('blocked')">添加</button>
            </div>
            <div id="blockedList"></div>
        </div>
        <div class="card">
            <h3>✅ 白名单管理</h3>
            <div style="display:flex; gap:6px; margin-bottom:8px;">
                <input type="text" id="whitelistInput" placeholder="IP/城市/省份" />
                <select id="whitelistType"><option value="ip">IP</option><option value="city">城市</option><option value="province">省份</option></select>
                <button class="btn btn-sm" onclick="addList('whitelist')">添加</button>
            </div>
            <div id="whitelistList"></div>
        </div>
    </div>

    <div class="card">
        <h3>🚫 被屏蔽用户详情</h3>
        <div class="scrollable">
            <table class="log-table">
                <thead><tr><th>IP</th><th>省份</th><th>城市</th><th>设备</th><th>次数</th><th>时间</th></tr></thead>
                <tbody id="blockedBody"></tbody>
            </table>
        </div>
    </div>

    <div class="card">
        <h3>✅ 未屏蔽用户详情</h3>
        <div class="scrollable">
            <table class="log-table">
                <thead><tr><th>IP</th><th>省份</th><th>城市</th><th>设备</th><th>次数</th><th>时间</th></tr></thead>
                <tbody id="unblockedBody"></tbody>
            </table>
        </div>
    </div>
</div>

<script>
    let currentConfig = {};

    function formatTime(iso) {
        return new Date(iso).toLocaleString('zh-CN', { timeZone: 'Asia/Shanghai' });
    }

    function loadStats() {
        fetch('/api/stats').then(r=>r.json()).then(d=>{
            document.getElementById('totalVisits').textContent = d.total || 0;
            document.getElementById('blockedVisits').textContent = d.blocked || 0;
            document.getElementById('unblockedVisits').textContent = d.unblocked || 0;
        });
    }

    function loadConfig() {
        fetch('/api/config').then(r=>r.json()).then(d=>{
            currentConfig = d;
            document.getElementById('urlInput').value = d.url || '';
            document.getElementById('fallbackUrlInput').value = d.fallbackUrl || '';
            
            setToggle('ipToggle', 'ipStatus', d.ipQueryEnabled === true);
            setToggle('cSegToggle', 'cSegStatus', d.cSegmentLimitEnabled === true);
        }).catch(err => console.error('加载配置失败:', err));
    }

    function setToggle(toggleId, statusId, isActive) {
        const t = document.getElementById(toggleId);
        const s = document.getElementById(statusId);
        if (!t || !s) return;
        if (isActive) {
            t.classList.add('active');
            s.textContent = '(已开启)';
        } else {
            t.classList.remove('active');
            s.textContent = '(已关闭)';
        }
    }

    function toggleSwitch(key, toggleId) {
        const t = document.getElementById(toggleId);
        const newState = !t.classList.contains('active');
        
        const statusId = key === 'ipQueryEnabled' ? 'ipStatus' : 'cSegStatus';
        setToggle(toggleId, statusId, newState);

        const body = {};
        body[key] = newState;
        fetch('/api/config', {
            method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)
        }).then(r=>r.json()).then(d=>{
            if(!d.success) {
                alert('保存失败，请重试');
                loadConfig(); 
            }
        }).catch(()=>{
            alert('网络错误');
            loadConfig();
        });
    }

    function saveConfig() {
        const url = document.getElementById('urlInput').value.trim();
        const fallbackUrl = document.getElementById('fallbackUrlInput').value.trim();
        
        document.getElementById('status1').textContent = '保存中...';
        fetch('/api/config', {
            method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ url, fallbackUrl })
        }).then(r=>r.json()).then(d=>{
            if(d.success) {
                document.getElementById('status1').textContent = '✅ 保存成功';
                loadConfig();
            } else {
                document.getElementById('status1').textContent = '❌ 保存失败';
            }
        });
    }

    function loadLists() {
        fetch('/api/blocked').then(r=>r.json()).then(d=>{
            let h = '';
            d.ips.forEach(i=>h+=\`<span class="blocked-item">IP:\${i} <span class="del" onclick="delItem('blocked','ip','\${i}')">✕</span></span>\`);
            d.cities.forEach(i=>h+=\`<span class="blocked-item">城:\${i} <span class="del" onclick="delItem('blocked','city','\${i}')">✕</span></span>\`);
            d.provinces.forEach(i=>h+=\`<span class="blocked-item">省:\${i} <span class="del" onclick="delItem('blocked','province','\${i}')">✕</span></span>\`);
            document.getElementById('blockedList').innerHTML = h || '暂无屏蔽';
        });
        fetch('/api/whitelist').then(r=>r.json()).then(d=>{
            let h = '';
            d.ips.forEach(i=>h+=\`<span class="whitelist-item">IP:\${i} <span class="del" onclick="delItem('whitelist','ip','\${i}')">✕</span></span>\`);
            d.cities.forEach(i=>h+=\`<span class="whitelist-item">城:\${i} <span class="del" onclick="delItem('whitelist','city','\${i}')">✕</span></span>\`);
            d.provinces.forEach(i=>h+=\`<span class="whitelist-item">省:\${i} <span class="del" onclick="delItem('whitelist','province','\${i}')">✕</span></span>\`);
            document.getElementById('whitelistList').innerHTML = h || '暂无白名单';
        });
    }

    function addList(type) {
        const val = document.getElementById(type + 'Input').value.trim();
        const t = document.getElementById(type + 'Type').value;
        if(!val) return;
        fetch('/api/' + type, { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({type:t, value:val}) })
        .then(()=>{ document.getElementById(type + 'Input').value=''; loadLists(); });
    }

    function delItem(type, key, val) {
        if(!confirm('确定删除?')) return;
        fetch('/api/'+type+'/'+key+'/'+encodeURIComponent(val), {method:'DELETE'}).then(()=>loadLists());
    }

    function loadVisitors() {
        const render = (data, tbodyId) => {
            const html = data.map(i=>\`<tr><td>\${i.ip}</td><td>\${i.region}</td><td>\${i.city}</td><td>\${i.device}</td><td>\${i.count}</td><td>\${formatTime(i.lastTime)}</td></tr>\`).join('');
            document.getElementById(tbodyId).innerHTML = html || '<tr><td colspan="6">暂无数据</td></tr>';
        };
        fetch('/api/visitors/blocked').then(r=>r.json()).then(d=>render(d, 'blockedBody'));
        fetch('/api/visitors/unblocked').then(r=>r.json()).then(d=>render(d, 'unblockedBody'));
    }

    loadStats(); loadConfig(); loadLists(); loadVisitors();
    setInterval(()=>{ loadStats(); loadVisitors(); }, 30000);
</script>
</body>
</html>
    `);
});

app.listen(PORT, () => {
    console.log('🚀 服务已启动，端口：' + PORT);
    console.log('🌐 活码页面：http://localhost:' + PORT + '/');
    console.log('🔧 管理后台：http://localhost:' + PORT + '/admin');
});