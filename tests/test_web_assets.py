"""Front-end libraries named by licence banners in bundled web assets."""

from __future__ import annotations

import io
import tarfile

from firmbom.analyze.detectors.web_assets import banners
from firmbom.scan import scan


def _names(text: str):
    return [(n, v, lic) for n, v, lic, _off, _q in banners(text)]


def test_banner_forms():
    assert _names("/*!\n * jQuery JavaScript Library v2.1.3\n * http://jquery.com/\n */") == [("jquery", "2.1.3", None)]
    assert _names("/** @license React v0.20.2\n * scheduler.production.min.js\n */") == [("scheduler", "0.20.2", None)]
    assert _names("/*!\n * Vue.js v2.6.14\n * Released under the MIT License.\n */") == [("vue", "2.6.14", "MIT")]
    assert _names("/*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, Inc. -- license (MIT): "
                  "https://github.com/facebook/regenerator */") == [("regenerator-runtime", None, "MIT")]
    assert _names("/*! normalize.css v8.0.1 | MIT License | github.com/necolas/normalize.css */") == [
        ("normalize.css", "8.0.1", "MIT")]
    # not preserved comments, or no library name
    assert _names("/* plain comment v1.2.3 */") == []
    assert _names("/*! Version v1.2.3 */") == []
    assert _names("/*! For license information please see main.js.LICENSE.txt */") == []


def test_file_name_and_version_constant():
    from firmbom.analyze.detectors.web_assets import library_constants as lc
    got = lambda rel, text="": {(n, v, b) for n, v, b, _o, _q in lc(rel, text)}  # noqa: E731
    assert ("jquery", "1.8.3", "file name") in got("var/www/js/jquery-1.8.3.min.js")
    assert ("bootstrap", "3.3.7", "file name") in got("a/bootstrap-3.3.7.js")
    assert ("jquery", "3.6.0", "version constant") in got(
        "a/x.js", 'var jQuery=function(){};jQuery.fn=jQuery.prototype={jquery:"3.6.0",constructor:jQuery}')
    assert ("lodash", "4.17.21", "version constant") in got("a/y.js", "var lodash=1;lodash.VERSION = '4.17.21';")
    assert ("moment", "2.10.6", "version constant") in got("a/m.js", "hooks.version = '2.10.6';")
    # a version constant alone, without the library's own name in the text, names nothing
    assert not got("a/z.js", "var VERSION = '4.17.21';")
    assert not got("a/jquery-notes.js", "// nothing")


def test_scan_reports_bundled_libraries(tmp_path):
    files = {
        "etc/hostname": b"box\n",
        "var/www/js/jquery-2.1.3.min.js": b"/*! jQuery v2.1.3 | (c) 2005, 2014 jQuery Foundation */\n!function(){}();",
        "var/www/app/main.js": b"/*! For license information please see main.js.LICENSE.txt */\n(()=>{})();",
        "var/www/app/main.js.LICENSE.txt": b"/*! regenerator-runtime -- Copyright (c) 2014-present, Facebook, "
                                           b"Inc. -- license (MIT): https://x */\n\n/** @license React v17.0.2\n"
                                           b" * react-dom.production.min.js\n */\n",
        "usr/lib/node_modules/x/dist/x.js": b"/*! jQuery v9.9.9 */",  # npm packages: package.json's job
    }
    img = tmp_path / "rootfs.tar"
    with tarfile.open(img, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    res = scan(img, tmp_path / "w", isolate=False)
    found = {(c.name, c.version): c for c in res.components}
    assert ("jquery", "2.1.3") in found and found[("jquery", "2.1.3")].purl == "pkg:npm/jquery@2.1.3"
    assert ("react-dom", "17.0.2") in found
    assert found[("regenerator-runtime", None)].licenses == ["MIT"]
    assert ("jquery", "9.9.9") not in found


def test_rtos_blob_with_embedded_web_pages(tmp_path):
    """An RTOS image holding its web interface as raw bytes, with no file system (Tenda's eCos images)."""
    filler = bytes((i * 37 + 11) & 0x7f | 0x80 for i in range(4096))
    blob = (filler * 8 + b"<!DOCTYPE html><html><head><title>Router</title></head></html>\x00"
            + b"/*! normalize.css v3.0.2 | MIT License | git.io/normalize */html{font-family:sans-serif}\x00"
            + b"/*! reasy-ui.js v1.0.3 2014-06-03 */\n(function(){})();\x00"
            + b'!function(a,b){var m="3.7.2",n=a.html5||{};var q="_html5shiv";}(this,document);\x00'
            + filler * 8)
    img = tmp_path / "rootfs.tar"
    with tarfile.open(img, "w") as tf:
        for name, data in {"etc/hostname": b"box\n", "fw/kernel.img": blob}.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    res = scan(img, tmp_path / "w", isolate=False)
    found = {(c.name, c.version) for c in res.components}
    assert ("normalize.css", "3.0.2") in found
    assert ("html5shiv", "3.7.2") in found
    # a banner with no licence or copyright in a blob is the vendor's own script
    assert not any(n == "reasy-ui.js" for n, _ in found)


def test_closed_corpus_web_libraries():
    """Libraries the vendor corpus ships whose banners the generic forms miss (bench/closed-source)."""
    from firmbom.analyze.detectors.web_assets import library_constants as lc
    got = lambda rel, text="": {(n, v) for n, v, _b, _o, _q in lc(rel, text)}  # noqa: E731
    assert _names("/*! jsTree - v3.0.0 - 2014-04-16 - (MIT) */")[0][:2] == ("jstree", "3.0.0")
    assert ("fancybox", "1.3.4") in got("www/js/jquery.fancybox.pack.js",
                                        "/*\n * FancyBox - jQuery Plugin\n * Simple and fancy lightbox alternative\n"
                                        " *\n * Copyright (c) 2008 - 2010 Janis Skarnelis\n *\n * Version: 1.3.4 (11/11/2010)\n */")
    # both banner forms of jquery-validation: "Plugin - v1.13.1" and the older "Plugin 1.9.0"
    assert ("jquery-validation", "1.13.1") in got("a/v.js", "/*! jQuery Validation Plugin - v1.13.1 - 10/14/2014 */")
    assert ("jquery-validation", "1.9.0") in got("a/v.js", "/**\n * jQuery Validation Plugin 1.9.0\n */")
    # a packed build's file name ("jquery-1.4.2.pack.js") still names its release
    assert ("jquery", "1.4.2") in got("www/js/jquery-1.4.2.pack.js")


def test_blind_audit_web_libraries():
    """Libraries the independent audit of the closed-source bench found in D-Link DIR-859 and TP-Link WR841N
    web roots: plugins named only in a plain comment header, and three that state no release."""
    from firmbom.analyze.detectors.web_assets import _purl_type, library_constants as lc
    got = lambda rel, text: {(n, v) for n, v, _b, _o, _q in lc(rel, text)}  # noqa: E731
    assert ("jquery-cookie", "1.4.1") in got("js/jquery.cookie.js", "/*!\n * jQuery Cookie Plugin v1.4.1\n")
    assert ("jquery-ui-touch-punch", "0.2.2") in got("js/t.js", "/*\n * jQuery UI Touch Punch 0.2.2\n")
    assert ("stylish-select", "0.4.9") in got("js/s.js", "/**\n* Stylish Select 0.4.9 - jQuery plugin to replace")
    assert ("jquery-selectbox", "0.2") in got("js/jquery.selectbox-0.2_new.js", "/*!\n * jQuery Selectbox plugin 0.2\n")
    assert ("jsaes", "0.1") in got("js/AES.js", "/*\n *  jsaes version 0.1  -  Copyright 2006 B. Poettering\n")
    md5 = ("/*\n * A JavaScript implementation of the RSA Data Security, Inc. MD5 Message\n * Digest Algorithm, as "
           "defined in RFC 1321.\n * Version 2.2 Copyright (C) Paul Johnston 1999 - 2009\n")
    assert ("paj-md5", "2.2") in got("js/md5.js", md5)
    # the same author's SHA-1 script is not md5.js
    assert not got("js/sha1.js", "/*\n * A JavaScript implementation of the Secure Hash Algorithm, SHA-1, as defined"
                                 "\n * in FIPS 180-1\n * Version 2.2 Copyright Paul Johnston 2000 - 2009.\n")
    assert ("json2", "2011-10-19") in got("js/json2.js", "/*\n    http://www.JSON.org/json2.js\n    2011-10-19\n")
    # no release stated: named without one
    assert ("rgraph", None) in got("js/RGraph.line.js", "/**\n * | This file is part of the RGraph package - you")
    assert ("excanvas", None) in got("js/excanvas.js", "  // set up externs\n  G_vmlCanvasManager = G_vmlCanvasManager_;")
    # a page that only tests for ExplorerCanvas is not it
    assert not got("js/page.js", "if (typeof G_vmlCanvasManager != 'undefined') G_vmlCanvasManager.initElement(c);")
    assert ("crypto-js", None) in got("js/cryptoJS.min.js", "var CryptoJS=CryptoJS||function(f,t){var e=1}")
    assert _purl_type("paj-md5") == "generic" and _purl_type("crypto-js") == "npm"


def test_heldout2_web_libraries():
    """Libraries of the ASUSTOR and DrayTek web roots (bench/closed-source-heldout2), in the forms those files use."""
    from firmbom.analyze.detectors.web_assets import library_constants as lc
    got = lambda rel, text: {(n, v) for n, v, _b, _o, _q in lc(rel, text)}  # noqa: E731
    assert ("extjs", "4.0.7") in got("libs/ext-4.0.7/ext-all.js",
                                     'Ext.type=Ext.typeOf})();(function(){var d="4.0.7",c;Ext.Version=c=Ext.extend(')
    # Ext 5's build string ("5.0.1255.1189") is not a release: the distribution folder states it
    ext5 = 'var Ext=Ext||{};Ext.setVersion("ext","5.0.1255.1189");Ext.setVersion("sencha-core","5.0.1255.1189")'
    assert got("jslibs/ext-5.0.1/ext-all.js", ext5) == {("extjs", "5.0.1")}
    assert got("jslibs/js/ext-all.js", ext5) == {("extjs", None)}
    assert ("extjs", "5.1.0") in got("x/ext-all.js", 'Ext.setVersion("ext", "5.1.0.107");')
    assert ("d3", "5.4.0") in got("libs/d3/d3.v5.min.js", "// https://d3js.org Version 5.4.0. Copyright 2018 Mike "
                                  "Bostock.\n(function(t,n){n(t.d3=t.d3||{})})")
    assert ("d3", "5.4.0") in got("libs/d3/d3.js", 'n(t.d3={});Ic.prototype=Fc.prototype,t.version="5.4.0",t.bisect=Jc')
    assert ("pica", "9.0.1") in got("libs/pica/pica.js", "/*!\n\npica\nhttps://github.com/nodeca/pica\n\n*/\n/**\n"
                                    " * version 9.0.1\n * download from https://github.com/nodeca/pica\n */")
    assert ("prototype", "1.7") in got("libs/prototype-min.js", 'var Prototype={Version:"1.7",Browser:(function(){')
    head = 'if(P.head_conf){for(var O in P.head_conf){}}var K=P[N.head]=function(){}'
    assert got("libs/headjs-0.99/head.min.js", head) == {("headjs", "0.99")}
    assert got("libs/js/head.min.js", head) == {("headjs", None)}
    assert ("flotr2", None) in got("libs/flotr/flotr.js", '("bean",this,function(){});b.Flotr=c})(),'
                                                          'Flotr.defaultOptions={colors:["#00A8F0"]}')
    banner = ("/**\n * jqPlot\n * Pure JavaScript plotting plugin using jQuery\n *\n * Version: {v}\n *\n"
              " * Copyright (c) 2009-2011 Chris Leonello\n */\n")
    assert ("jqplot", "1.0.4r1121") in got("jqplot/jqplot.min.js", banner.format(v="1.0.4r1121"))
    # jqPlot's copy of ExplorerCanvas carries the jqPlot banner unexpanded: it is not jqPlot, and states no release
    excanvas = banner.format(v="@VERSION") + "G_vmlCanvasManager=e;CanvasRenderingContext2D=D;G_vmlCanvasManager._version=888})()};"
    assert got("jqplot/excanvas.min.js", excanvas) == {("excanvas", None)}
    assert ("msdropdown", "3.5.2") in got("JS/jquery.dd.js", "var msBeautify=msBeautify||{};(function($){msBeautify="
                                                             "{version:{msDropdown:'3.5.2'},author:\"Marghoob Suleman\"")
    assert ("javascript-infovis-toolkit", "2.0.1") in got(
        "JS/jit-yc.jar", '(function(){window.$jit=function(x){};$jit.version="2.0.1";var c=function(w){}')


def test_scan_reads_a_script_named_jar(tmp_path):
    """A ".jar" that is text is a renamed script (DrayTek's jit-yc.jar); a ".jar" that is a zip is Java's."""
    files = {
        "etc/hostname": b"box\n",
        "www/JS/jit-yc.jar": b"/*\nCopyright (c) 2011 Sencha Inc. - Author: Nicolas Garcia Belmonte\n*/\n"
                             b'(function(){window.$jit=function(x){};$jit.version="2.0.1";})();\n',
    }
    img = tmp_path / "rootfs.tar"
    with tarfile.open(img, "w") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    res = scan(img, tmp_path / "w", isolate=False)
    assert ("javascript-infovis-toolkit", "2.0.1") in {(c.name, c.version) for c in res.components}


def test_vue_router_is_not_vue():
    """vue-router's release constant sits beside ``window.Vue``: it names vue-router, not Vue (FRITZ!Box vendor.js)."""
    from firmbom.analyze.detectors.web_assets import library_constants as lc
    got = lambda text: {(n, v) for n, v, _b, _o, _q in lc("js/vendor.js", text)}  # noqa: E731
    router = ('o.beforeRouteEnter=o.beforeRouteLeave=o.created}},Tt.version="3.0.6",k&&window.Vue&&'
              'window.Vue.use(Tt);const Lt=Tt}')
    assert got(router) == {("vue-router", "3.0.6")}
    assert ("vue-router", "3.0.6") in got("function VueRouter(){}VueRouter.version = '3.0.6';\n\nif (inBrowser && "
                                          "window.Vue) {\n  window.Vue.use(VueRouter);\n} // beforeRouteEnter")
    vue2 = 'Object.defineProperty($r,"FunctionalRenderContext",{value:Me}),$r.version="2.6.12";var Ir=v("style,class")'
    assert got(router + vue2) == {("vue-router", "3.0.6"), ("vue", "2.6.12")}


def test_heldout3_web_libraries():
    """Libraries of the Linksys, Zyxel and Mennekes web roots (bench/closed-source-heldout3), in the forms those
    files use: minified constants and banners in their own layouts."""
    from firmbom.analyze.detectors.web_assets import banners, library_constants as lc
    got = lambda rel, text: {(n, v) for n, v, _b, _o, _q in lc(rel, text)}  # noqa: E731
    lodash4 = ('/**\n * @license\n * Lodash lodash.com/license | Underscore.js 1.8.3 underscorejs.org/LICENSE\n */\n'
               ';(function(){On.VERSION="4.17.4",u("bind bindKey curry curryRight partial partialRight".split(" "))})')
    assert ("lodash", "4.17.4") in got("js/lib/lodash.js", lodash4)
    assert ("lodash", "1.3.1") in got("js/lib/lodash.underscore.js",
                                      "/**\n * @license\n * Lo-Dash 1.3.1 (Custom Build) lodash.com/license\n */")
    router = 'Nt.install=J,Nt.version="3.6.5",Nt.isNavigationFailure=kt,Nt.NavigationFailureType=bt,K&&window.Vue'
    assert ("vue-router", "3.6.5") in got("js/vendor.js", router + " beforeRouteEnter")
    assert ("jquery-cookie", None) in got("js/lib/jquery.cookie.js",
                                          "/**\n * jQuery Cookie plugin\n *\n * Copyright (c) 2010 Klaus Hartl\n */")
    assert ("swfobject", "2.2") in got("js/lib/swfobject.js",
                                       "/*\tSWFObject v2.2 <http://code.google.com/p/swfobject/> */ var swfobject=1")
    wheel = ("/*! Copyright (c) 2009 Brandon Aaron (http://brandonaaron.net)\n * Version: 3.0.2\n *\n */\n"
             "$.event.special.mousewheel = {}")
    assert ("jquery-mousewheel", "3.0.2") in got("ext/jquery.mousewheel.js", wheel)
    assert ("popper.js", "1.16.1") in got("js/vendor.js", "/**!\n * @fileOverview Kickass library to create and place "
                                                          "poppers near their reference elements.\n * @version 1.16.1\n")
    assert ("es6-promise", "4.2.8") in got("js/vendor.js", " *            See https://raw.githubusercontent.com/"
                                                           "stefanpenner/es6-promise/master/LICENSE\n * @version   v4.2.8+1e68dce6\n")
    assert ("bootstrap-vue", "2.23.1") in got("js/vendor.js",
                                              "/*!\n * BootstrapVue 2.23.1\n *\n * @link https://bootstrap-vue.org\n")
    assert ("is-buffer", None) in got("js/vendor.js", "/*!\n * Determine if an object is a Buffer\n *\n"
                                                      " * @author   Feross Aboukhadijeh <https://feross.org>\n")
    touch = ('/*\n    Copyright(c) 2010 Sencha Inc.\n    http://www.sencha.com/touchlicense\n*/\n'
             'Ext.apply(Ext,{version:"1.1.0",versionDetail:{major:1,minor:1,patch:0}})')
    assert ("sencha-touch", "1.1.0") in got("mobile/sencha/sencha-touch.js", touch)
    # a page that merely embeds a Flash movie is not SWFObject
    assert "swfobject" not in {n for n, _ in got("index.js", 'var x="application/x-shockwave-flash"')}
    assert ("html5shiv", "3.2") in {(n, v) for n, v, *_ in banners("/*! HTML5 Shiv v3.2 | @jon_neal | MIT/GPL2 Licensed */")}
