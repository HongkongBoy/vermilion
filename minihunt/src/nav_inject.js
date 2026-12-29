(function() {
  // 重注入校验：只看 _navInjected 不够——切换小程序后旧 frame 已脱离存活 frame 树，
  // 但残留的 nav 对象还持有旧 wxFrame 引用，__wxConfig 对象照常可读，
  // 导致 get_app_info 读到旧小程序的 appid/页面清单（跨会话污染实证问题）。
  // 仅当 nav 存在、wxFrame 仍存活、且该 frame 仍在当前存活 frame 树里才跳过
  function _staleNav() {
    try {
      var nav = window.nav;
      if (!nav || !nav.wxFrame) return true;
      var f = nav.wxFrame;
      if (f === window) return !(f.wx && f.__wxConfig);
      // 在顶层与父窗口的存活 frame 树里找这个 frame 引用；已 detach 的 frame 找不到
      var pools = [window, window.parent];
      for (var pi = 0; pi < pools.length; pi++) {
        try {
          if (pools[pi] === f) return !(f.wx && f.__wxConfig);
          var fr = pools[pi].frames;
          for (var i = 0; i < fr.length; i++) {
            if (fr[i] === f) return !(f.wx && f.__wxConfig);
          }
        } catch (e) {}
      }
      return true; // 旧 frame 已不在存活 frame 树 = 残留，需要重建
    } catch (e) { return true; }
  }
  if (window._navInjected && !_staleNav()) return;
  window._navInjected = true;

  class UniversalMiniProgramNavigator {
    constructor() {
      this.wxFrame = null;
      this.config = null;
      this.allPages = [];
      this.tabBarPages = [];
      this.categorizedPages = {};
      this.menuItems = [];
      this._customHeaders = {};
      this._redirectGuard = false;
      this._blockedRedirects = [];
      this.init();
    }

    init() {
      if (!this.detectMiniProgramEnvironment()) {
        console.error('未检测到小程序环境');
        return;
      }
      this.loadConfiguration();
      this.categorizePages();
    }

    detectMiniProgramEnvironment() {
      if (typeof wx !== 'undefined' && typeof getCurrentPages !== 'undefined') {
        this.wxFrame = window;
        return true;
      }
      if (typeof window !== 'undefined' && window.frames) {
        for (let i = 0; i < window.frames.length; i++) {
          try {
            const frame = window.frames[i];
            if (frame.wx && frame.__wxConfig) {
              this.wxFrame = frame;
              return true;
            }
          } catch (e) {}
        }
      }
      try {
        if (window.parent && window.parent.frames) {
          for (let i = 0; i < window.parent.frames.length; i++) {
            try {
              const frame = window.parent.frames[i];
              if (frame.wx && frame.__wxConfig) {
                this.wxFrame = frame;
                return true;
              }
            } catch (e) {}
          }
        }
      } catch (e) {}
      return false;
    }

    loadConfiguration() {
      this.config = this.wxFrame.__wxConfig;
      this.allPages = [].concat(this.config.pages || []);

      // 补充分包页面
      var subPkgs = this.config.subPackages || this.config.subpackages || [];
      var allPages = this.allPages;
      subPkgs.forEach(function(pkg) {
        (pkg.pages || []).forEach(function(page) {
          var fullPath = pkg.root + '/' + page;
          if (allPages.indexOf(fullPath) === -1) {
            allPages.push(fullPath);
          }
        });
      });

      // 去重
      var seen = {};
      this.allPages = this.allPages.filter(function(p) {
        if (seen[p]) return false;
        seen[p] = true;
        return true;
      });

      if (this.config.tabBar && this.config.tabBar.list) {
        this.tabBarPages = this.config.tabBar.list.map(function(tab) {
          return tab.pagePath.replace('.html', '');
        });
      }
    }

    categorizePages() {
      this.categorizedPages = {
        tabbar: [], auth: [], home: [], list: [], detail: [],
        form: [], user: [], order: [], payment: [], setting: [], other: []
      };
      var self = this;
      this.tabBarPages.forEach(function(page) {
        self.categorizedPages.tabbar.push({
          url: page, name: page, method: 'switchTab', type: 'tabbar'
        });
      });
      var categoryKeywords = {
        auth: ['login', 'register', 'auth', 'sign', 'entry', 'bridge'],
        home: ['home', 'index', 'main', 'dashboard'],
        list: ['list', 'List'],
        detail: ['detail', 'Detail', 'info', 'Info'],
        form: ['form', 'Form', 'add', 'Add', 'edit', 'Edit', 'confirm'],
        user: ['user', 'User', 'profile', 'Profile', 'person'],
        order: ['order', 'Order', 'transaction', 'record'],
        payment: ['pay', 'Pay', 'payment', 'recharge'],
        setting: ['setting', 'Setting', 'config', 'Config']
      };
      this.allPages.forEach(function(page) {
        if (self.tabBarPages.includes(page)) return;
        var pageInfo = { url: page, name: page, method: 'navigateTo', type: 'normal' };
        var categorized = false;
        for (var category in categoryKeywords) {
          var keywords = categoryKeywords[category];
          if (keywords.some(function(kw) { return page.toLowerCase().includes(kw.toLowerCase()); })) {
            self.categorizedPages[category].push(pageInfo);
            categorized = true;
            break;
          }
        }
        if (!categorized) self.categorizedPages.other.push(pageInfo);
      });
      // Build flat menuItems
      var items = [];
      Object.keys(this.categorizedPages).forEach(function(cat) {
        self.categorizedPages[cat].forEach(function(p) { items.push(p); });
      });
      this.menuItems = items;
    }

    // 获取原始导航方法（绕过防跳转 hook）
    _getNav(method) {
      if (this._redirectGuard) {
        if (method === 'redirectTo' && this._origRedirectTo) return this._origRedirectTo;
        if (method === 'reLaunch' && this._origReLaunch) return this._origReLaunch;
        if (method === 'navigateTo' && this._origNavigateTo) return this._origNavigateTo;
      }
      return this.wxFrame.wx[method];
    }

    goTo(url) {
      var isTabBar = this.tabBarPages.some(function(page) {
        return page === url || page === url.replace('/', '') || ('/' + page) === url;
      });
      var options = {
        url: url.startsWith('/') ? url : '/' + url,
        success: function() {},
        fail: function() {}
      };
      if (isTabBar) {
        this.wxFrame.wx.switchTab(options);
      } else {
        this._getNav('navigateTo').call(this.wxFrame.wx, options);
      }
    }

    _safeNavigate(pageUrl) {
      var self = this;
      return new Promise(function(resolve) {
        var url = pageUrl.startsWith('/') ? pageUrl : '/' + pageUrl;
        self._getNav('reLaunch').call(self.wxFrame.wx, {
          url: url,
          success: function() { resolve(true); },
          fail: function() {
            self.wxFrame.wx.switchTab({
              url: url,
              success: function() { resolve(true); },
              fail: function() {
                self._getNav('redirectTo').call(self.wxFrame.wx, {
                  url: url,
                  success: function() { resolve(true); },
                  fail: function() { resolve(false); }
                });
              }
            });
          }
        });
      });
    }

    back(delta) {
      delta = delta || 1;
      this.wxFrame.wx.navigateBack({
        delta: delta,
        success: function() {},
        fail: function() {}
      });
    }

    current() {
      try {
        if (this.wxFrame.getCurrentPages) {
          var pages = this.wxFrame.getCurrentPages();
          if (pages.length > 0) {
            var cur = pages[pages.length - 1];
            return cur.route || cur.__route__ || '';
          }
        }
        return '';
      } catch (e) {
        return '';
      }
    }

    _installHook() {
      if (this._hooked) return;
      this._hooked = true;
      this._capturedAPIs = [];
      this._allCapturedAPIs = {};
      this._globalAPIs = [];
      this._globalAPISet = new Set();
      var wx = this.wxFrame.wx;
      var self = this;
      var methods = ['request', 'uploadFile', 'downloadFile'];
      this._originalMethods = {};
      methods.forEach(function(method) {
        if (wx[method]) {
          self._originalMethods[method] = wx[method];
          wx[method] = function(options) {
            var reqMethod = (options.method || (method === 'request' ? 'GET' : method)).toUpperCase();
            var url = options.url || '';
            var apiInfo = { url: url, method: reqMethod, timestamp: new Date().toLocaleTimeString(), type: method };
            self._capturedAPIs.push(apiInfo);
            var dedupeKey = reqMethod + '|' + self._extractPath(url);
            if (!self._globalAPISet.has(dedupeKey)) {
              self._globalAPISet.add(dedupeKey);
              self._globalAPIs.push(apiInfo);
            }
            // merge custom headers
            if (self._customHeaders && Object.keys(self._customHeaders).length > 0) {
              options.header = options.header || {};
              for (var hk in self._customHeaders) {
                if (self._customHeaders.hasOwnProperty(hk)) {
                  options.header[hk] = self._customHeaders[hk];
                }
              }
            }
            return self._originalMethods[method].call(wx, options);
          };
        }
      });
    }

    _uninstallHook() {
      if (!this._hooked) return;
      var wx = this.wxFrame.wx;
      var self = this;
      Object.keys(this._originalMethods).forEach(function(method) {
        wx[method] = self._originalMethods[method];
      });
      this._hooked = false;
    }

    _extractPath(url) {
      if (!this._pathCache) this._pathCache = {};
      if (this._pathCache[url]) return this._pathCache[url];
      var path;
      try { path = new URL(url).pathname; } catch(e) { path = url.split('?')[0]; }
      this._pathCache[url] = path;
      return path;
    }

    _sleep(ms) {
      return new Promise(function(resolve) { setTimeout(resolve, ms); });
    }

    stopAutoVisit() {
      this._isAutoVisiting = false;
    }

    getAPIs() {
      return this._globalAPIs || [];
    }

    getResults() {
      return this._autoVisitResults || {};
    }

    enableRedirectGuard() {
      if (this._redirectGuard) return {ok:true, already:true};
      this._redirectGuard = true;
      this._blockedRedirects = [];
      var wx = this.wxFrame.wx;
      var self = this;
      this._origRedirectTo = wx.redirectTo;
      this._origReLaunch = wx.reLaunch;
      this._origNavigateTo = wx.navigateTo;
      // hook redirectTo — 拦截强制跳转，调用 success 防止页面卡死
      wx.redirectTo = function(options) {
        var url = (options && options.url) || '';
        self._blockedRedirects.push({type:'redirectTo', url:url, time:new Date().toLocaleTimeString()});
        console.warn('[防跳转] 已拦截 redirectTo:', url);
        if (options && options.success) options.success({errMsg:'redirectTo:ok'});
        if (options && options.complete) options.complete({errMsg:'redirectTo:ok'});
      };
      // hook reLaunch — 拦截强制重启
      wx.reLaunch = function(options) {
        var url = (options && options.url) || '';
        self._blockedRedirects.push({type:'reLaunch', url:url, time:new Date().toLocaleTimeString()});
        console.warn('[防跳转] 已拦截 reLaunch:', url);
        if (options && options.success) options.success({errMsg:'reLaunch:ok'});
        if (options && options.complete) options.complete({errMsg:'reLaunch:ok'});
      };
      // hook navigateTo — 拦截跳转新页面
      wx.navigateTo = function(options) {
        var url = (options && options.url) || '';
        self._blockedRedirects.push({type:'navigateTo', url:url, time:new Date().toLocaleTimeString()});
        console.warn('[防跳转] 已拦截 navigateTo:', url);
        if (options && options.success) options.success({errMsg:'navigateTo:ok'});
        if (options && options.complete) options.complete({errMsg:'navigateTo:ok'});
      };
      return {ok:true};
    }

    disableRedirectGuard() {
      if (!this._redirectGuard) return;
      this._redirectGuard = false;
      var wx = this.wxFrame.wx;
      if (this._origRedirectTo) wx.redirectTo = this._origRedirectTo;
      if (this._origReLaunch) wx.reLaunch = this._origReLaunch;
      if (this._origNavigateTo) wx.navigateTo = this._origNavigateTo;
      this._origRedirectTo = null;
      this._origReLaunch = null;
      this._origNavigateTo = null;
    }

    getBlockedRedirects() {
      return this._blockedRedirects || [];
    }

    isRedirectGuardOn() {
      return !!this._redirectGuard;
    }
  }

  try {
    window.nav = new UniversalMiniProgramNavigator();
  } catch (e) {
    console.error('Navigator init failed:', e.message);
  }

  // 【二开·流量归属】hook wx.request：把业务请求与当前 appid 绑定，
  // 解决 mitmdump local:WeChatAppEx 按进程名拦截导致多小程序流量混录的问题。
  // 每条记录 = {appid, url, method, data, header, ts}，主服务 evaluate_js 读取并按 appid 隔离。
  try {
    var _nav = window.nav;
    var _wx = _nav && _nav.wxFrame && _nav.wxFrame.wx;
    if (_wx && _wx.request && !_wx.__minihunt_traffic_hooked) {
      var _appid = (_nav.config && _nav.config.appid) || '';
      try {
        if (!_appid && _wx.getAccountInfoSync) {
          var _ai = _wx.getAccountInfoSync();
          _appid = (_ai && _ai.miniProgram && _ai.miniProgram.appId) || '';
        }
      } catch (e) {}
      var _origRequest = _wx.request;
      _wx.request = function(options) {
        try {
          var o = options || {};
          var q = window.__minihunt_traffic = window.__minihunt_traffic || [];
          if (q.length < 500) {
            q.push({
              appid: _appid,
              url: o.url || '',
              method: (o.method || 'GET').toUpperCase(),
              data: o.data,
              header: o.header,
              ts: Date.now(),
            });
          }
        } catch (e) {}
        return _origRequest.call(this, options);
      };
      _wx.__minihunt_traffic_hooked = true;
    }
  } catch (e) {}
})();
