package ir.separ.android.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Compact bundled snapshot of public Persian-language Android malware & phishing indicators.
 *
 * Attribution (CC BY 4.0):
 *   MALVORA / Webamooz — https://malvora.webamooz.com (https://github.com/hregy/malvora)
 *
 * Safety notes:
 * - Zero shared-hosting apex domains (only specific malicious subdomains).
 * - Zero official Iranian banking/government/crypto domains.
 * - Generic package names (e.g. fox.com) excluded to avoid false positives.
 * - 100% offline, pure Java (Android API 23+).
 */
public final class MalvoraThreatFeed {

    public static final String ATTRIBUTION = "MALVORA / Webamooz (CC BY 4.0)";
    public static final String SNAPSHOT_DATE = "2026-12-26";

    private static final String DOMAINS_RAW =
        "V:adislran.info;X:alokosnnt.xyz;L:amirfishwork-sys.github.io;V:api.bemeabolytr.click;V:api.bemeemamra.click;" +
        "V:api.clickhoused.click;V:api.cloudstoragedsh.click;V:api.distinctiocum.forum;V:api.dooleymorar.site;" +
        "V:api.drrahemamr.click;S:api.ele3ncsai0husy.sbs;V:api.elsedmathers.click;V:api.enchancedbased.cfd;" +
        "V:api.ewt2hgcaliu6vseb.sbs;L:api.gerda5vkaz8snfk.sbs;V:api.haromsparon.click;V:api.jaliliwebsites.click;" +
        "V:api.kynvera.cfd;V:api.nothingelses.click;L:api.shau6f1nel9haout.cyou;V:api.sjjsjosisy33.cfd;V:api.solidnet95.cfd;" +
        "V:api.spendingufg.cfd;V:api.swiftport22.cfd;V:api.worthlangw.info;C:app.gallerycatx.site;C:app.lokhtkon.site;" +
        "C:app.meowcatis.sbs;C:app.opencatx.click;C:app.peykar.site;L:app.rdxapp.cfd;L:arv21iakesr9eb.sbs;U:asanbar.site;" +
        "U:asnkari.xyz;U:atomicwallet.st;S:baxspiderremote.24-7.ro;L:bazakl.shop;L:bcpog.top;V:bemeemamra.click;U:bmqe.click;" +
        "R:bnvgt.store;U:bopalo.top;X:bot.eshoptell.com;L:brwexi.org;L:bue2avnu63.lifestyle;V:c978e75f1.jgu4kyc5yv.sbs;" +
        "V:c978e75f17.adislran.info;V:c978e75f17.cp-stores.store;V:c978e75f17.ravenlabsx.sbs;V:c978e75f17.tc-spin.site;" +
        "V:carddavat.top;C:cdn-9f3a.peykar.site;U:chekgez.pro;V:coreagent.vx1rk2cwm4qw.sbs;V:davatnamee.online;" +
        "V:davatnameh.top;V:davatnameh.xyz;V:davatnames.click.vammeli.site;V:davatnames.shop;L:desktop.bcpog.top;" +
        "L:desktop.spacehomes.site;V:distinctiocum.forum;U:divar.lol;V:dlvar.lol;K:dm.apichanger.icu;V:dooleymorar.site;" +
        "V:drrahemamr.click;Z:dudjl.freehost.io;C:dvteam.xyz;V:e-d-l-ir.online;V:e.estlmsana.space;U:e4dlir.site;V:ebmehr.site;" +
        "L:ecozar.site;L:edb7gqln9u.food;C:edge-7c4a.peykar.site;V:edlawe.cc;U:egix.click;U:ele3ncsai0husy.sbs;V:enfoa.work;" +
        "Z:er.rdomers.buzz;V:esivm.sbs;V:estlm.space;L:et.wj3o8he3p8ievc2n.sbs;U:etebarami.net;U:eznplvn.org;" +
        "L:fe.zimeridsav3rsm.online;L:fmqxzrsjseg.site;L:forapnelo.online;C:gallery.alderx.site;C:gallerycatx.site;" +
        "L:gerda5vkaz8snfk.sbs;U:gombol.sbs;L:gomklgdris.shop;L:hami.my;U:hamrah-tejarat.ml;V:haromsparon.click;U:humselo.sbs;" +
        "V:idareir.site;L:imemad.space;U:inmagged.sbs;U:iradl.ca;U:jojeanari.online;F:jojekoskesh.space;L:khabar24.online;" +
        "V:khidori.site;V:khodezhari.org;Z:kooro.skin;U:kosmosah.lol;C:lace-honor-tablets-engage.trycloudflare.com;" +
        "U:lassion.sbs;L:le.dhjt5jpf4danl2ipbx.sbs;C:lokhtkon.site;U:lorifieles.sbs;U:mamad0098.s2026h.space;L:mamadrat.shop;" +
        "V:mcir.yt;U:meanshiti.lat;C:meowcatis.sbs;V:miashat.estlm.space;U:miashat.sabt.space;L:mib4i371zea.yachts;" +
        "U:mirtavo.sbs;L:mmdbeti.cfd;U:mnaxaou.sbs;U:montaga.top;P:mremote.lol;V:namedavat.carddavat.top;V:namedavat.sbs;" +
        "V:ncysg.sbs;V:newinflimo.site;V:nexo.cyberbot.space;V:niosevmreen.site;U:nshaprak-ir.tk;L:okitkeeblaeli.shop;" +
        "L:olpedrvvdvffw.site;C:peykar.site;U:poogrszllslsd.store;F:powerofsky.site;V:pro-net.online;X:pro.ani-cloud.top;" +
        "L:rdxapp.cfd;S:remotenewspider.shop;S:remoteservice.shop;U:rolap.top;M:s.shokolati.pro;V:sabt.space;U:saomese.sbs;" +
        "L:seerceswq.online;U:shahparak-ir.ml;U:shapalak.tk;L:shau6f1nel9haout.cyou;M:shokolati.pro;V:shopetrs.org;" +
        "U:sibche.org;Z:sie.freehost.io;U:sodama.top;X:storm-rcwh.online;C:sv2.lokhtkon.site;V:szpl.click;D:telmebot.xyz;" +
        "U:the6.cfd;V:thesub.tr;U:topserver2.fun;U:topv1.sbs;U:trhfc.shop;V:tyliver.xyz;U:verifycenters.help;L:viiiriiiv.shop;" +
        "V:visual-green-iqfybuo5.edgeone.dev;V:w5mfsuy74pa22153.dk0vx6zbx9jy.sbs;V:w5mfsuy74pa22153.jakm6blvoqi1.sbs;" +
        "V:w5mfsuy74pa22153.v4lahyms7xdr.sbs;C:web.lokhtkon.site;U:webmail.authsyrcm.com;L:weisoza.shop;L:wekl.weisoza.shop;" +
        "L:wj3o8he3p8ievc2n.sbs;F:workonly.site;K:ws.sconnect.icu;P:wwontop.lol;V:xmmv.click;X:xsup.xyz;U:yadegary.top;" +
        "V:yalda-iranian.com;V:zerpm.com;L:zimeridsav3rsm.online;V:zmcup.sbs;U:zokana.top";

    private static final String PACKAGES_RAW =
        "L:com.android.keystore.secure;V:com.android.novaris.app;L:com.android.trust.provider;H:com.auth.nofuz.shad;" +
        "L:com.brightpath.studymate;V:com.champlinapp;V:com.chvi.pool;X:com.drnull.v5;C:com.dwzysfylo9;L:com.elgfus.app;" +
        "X:com.errorforcode.netix;L:com.ewfopjfopwfjfjo;L:com.fyilk.mrgit;L:com.google.android.trustcore;C:com.itl8m1nnhx;" +
        "L:com.ker.ir;V:com.learnsphere.pathfinder;M:com.mad.api;U:com.marmolak;F:com.money.funytun;V:com.nexo.pwqvt7lar6m;" +
        "V:com.nextwave.platform;L:com.novinyaran.mehr;R:com.pastmasters.team;C:com.r800n8r0t2;L:com.redox.xyz;" +
        "C:com.sky.tools2;S:com.spider.legend;U:com.temptation.lydia;P:com.vanta.edge;V:com.velora.cloud;X:com.xnotice.app;" +
        "L:eliotbc.ir;L:foxteam.com;V:io.obsidianx;V:io.obsidianx.dsi;V:io.zenflow.core;V:ir.avanegar.core;L:mad.net;" +
        "L:matinlurd.com;L:saeedrat.ir;H:shad.khadamat;S:spiderlegend.app;L:ytonrt.com";

    private static final String APKS_RAW =
        "V:00926bd83f238cefdbe1493c8963431f48a641f35a869df2c4a9a62c01e38a72;" +
        "V:00b6fc6ec402e63079dc75820971fc9c964a675ab4cc2a5b887f8ca8cad6739f;" +
        "V:011b176c05fb69915e39cc800305ac5e70904a3b7c3f52070c299cb0f9adcd28;" +
        "V:0178cc8054f9e3fa3d86347363882d0876c01e06075f8e66265f8025c747966a;" +
        "V:0189fc7e114fdcc7edf681cf56f84f37605604dbefbae29a53c6800bdecedfeb;" +
        "V:02bcbbfafe3a7de905074a849eba959771561ebf9a99ad98c9a132f2ebe4afa7;" +
        "L:03f06e16570b63fdc69768e89bf80b24a7f0343ae1f7d22fce568dc7d218e4eb;" +
        "V:04bcf778464fcd26bb2539a88cbbe3ddbb1d23198183feda5ea93628cffb93c8;" +
        "V:05b9282b1e9e36240827d0f56e793c9e232044a6abcfe26fcbfa448af22958de;" +
        "L:06d21f998c66b164bbb438a71913cbcd85da73366d363803c67721de2c6cd6fa;" +
        "V:096e6c073f8034ce8663aa8c990592e86894ca4420e2d9bbb54b5ca932fe6790;" +
        "L:0b03d0ac0e5539bed55b6b643fc69c0071329938aa1b9aa1c1e736cd32f5d65d;" +
        "V:0b616db0afaf2af69fe7439f3a45fdf4f406aedbad433a0ed03cef76d514d8c4;" +
        "V:0be9516cf163e00749f25ad011d56af6a6c30195b828f4ca59d582dadcb3b34c;" +
        "L:0c8876e4cf7975ef4e7dcf2c2a3ad6e743439e8a7354c11d526fe17398d922a4;" +
        "V:0e71b11e8184ce396a907376f766da62f9eac792ba9a4bfdb96b1eed7de001cf;" +
        "V:0f74939c6348bd8d1c43138a404473d2fd6da0a53ca421b4d30487186caea669;" +
        "V:0f8c4a971ab4a8744c69fef13ba470096f4487b416a6099456d530e81ba72504;" +
        "V:128e76577b7b28de6e1b5c36e9d08e23f8f57c91b222cc2da8c335e469d68678;" +
        "L:148bc53b74d19456260afa76c67b64a383cdf089a373f1487448839ac5b47fdb;" +
        "C:14c21613bcb309fb7542ff25aa5c12014c76a35669733b1b9f154c055e3737de;" +
        "R:14fbd5cce0fafd9e440c1845ff93284a4d287e1a6abf2bad204a5332ff212b72;" +
        "C:14fe4a58404480a095b4a9316d8990ad704a04c265815302f25e1fa5deccb604;" +
        "V:1533eb50eb56cf9d84eafb2d555e35e31bfd7353b7aa5c6d4d1507b1376eefa6;" +
        "H:16b0b0da4e80c30af0cd44f4062779be43a1758bc25c6b9e3385203f8cc4631b;" +
        "V:170c73b251ae978e59989f6799b4b2c4b0098fdc5a8230dfabd0b52fa523ef05;" +
        "P:182a4f980cb8fe0c38ad53430ae01ffb068fe1dd85f234fd34b82a735f6a5e68;" +
        "V:18f548910068b3c575653bfde32fcdb92330ad89103f8193d44628b93d33d773;" +
        "V:1b76f193bfe4ec2d456f2d0f2e672bd366a4621a8e358984643acf5716f8b8d5;" +
        "V:1df330e6dc58060664a402785d83d0fac4c7d9455d76e29841aec0c10393abeb;" +
        "V:1e7503dc868c515d428c990635f9909203a5c2aa37ee25af3ef2dfae1643d278;" +
        "S:1e94fa15b5c0ee306a05456e388c02a94b493655ac6b8549db1b65ec48581b50;" +
        "C:1f0d78efd8bf8b126202c88fddd98aba90b1898dd79b3c11b3644d050d924034;" +
        "L:1fc412434e4e2bb6780489458ffa7b0abd8b3a095e54818ac640f1018ff93d3b;" +
        "V:21b424ef4c3bbf405dfff5d896f92c4413aaffe4fd66d4a01890ae9f244f90d3;" +
        "H:2502b9e8dd22859cf2ad8ea5e72b59970c079d07739315a8d39211245c3097d0;" +
        "L:25a51b8f25430c29a24312fad14d832e874eb357896864611f12f366811645a6;" +
        "L:292917b659d3763f2611c9bff9810d3924e97ba9867a49e348748ef358b583c3;" +
        "L:29da63ec9c3b738deddb2446b4fbcad167011425ee29b801ef70802f410dd2e3;" +
        "V:2ab3e8353634d12fc30e37dc994055492deb10f71b7426f4bd69a903e9aa4e06;" +
        "V:2e0bfba4657adcd4483ae0c2f57eb0b217dbb1da3cc76f05efa4dbd5998d917e;" +
        "C:2feebfe0d5063f08a0bdfbfe5d2fd21f773411d80ebea1e7ea6f824b3abf47d5;" +
        "X:3065b15fab0399f92adae43894075421ede75116b05a6326ce1f94af866b955b;" +
        "V:3105cc15c318e81a473bde15ef7ed0f45d32b0811e7f262805e0abcc6f925c7c;" +
        "L:33192998f92e125988d5705ddbef7ab74b970ff0bb1ee9260ed2c374f698369d;" +
        "C:332490bea385a626157757f431b485e372c01a021c22c93e141e2de055a84b8a;" +
        "S:3499c28661b5e3ba10af6a094e409c146889bf2cdab772d3db7053200c8ad61e;" +
        "V:363f72a79b1471dc57b592f6ebf21130210b863eedf908c3729b841fe4ffdb92;" +
        "V:370a8ae7f56ff1982b1dba6172e5a935dbe7589573fe7e8e3318e52d888516b3;" +
        "V:37427c2cbcf59f4dc2c885ea8a57b595c9f2b19bff73ea2b9bd7aaeebb70a891;" +
        "V:3ad8f086d1f85b1191fd2cd2e86a5fc7b384ae2d7aa0e7d65d17b4f5ce3d3115;" +
        "L:3ce9ade9efe390b7eb7ba4e43a5fa2d1e9d3149991351a9b1b6184f0bbb3036b;" +
        "L:3d03a5ec3e0b60e45e9c23baeabd6c743ac3af37b13e6d2b0538fd9dff256ef8;" +
        "L:3f13daa0eb3c8d7cc98aa1abc2f6ad134ba8c3984f37afc533fa88524d412836;" +
        "L:403c7fb2d1bad1666cea2b98ea00c225de7e32f02ddc9b15cb3a34a5fa69bb4b;" +
        "V:4132d8a9684381747e34b32d36e38944c3a1706857aa6b8505c74b1321ead521;" +
        "V:42ee59250502aee34578427a464878ccf9d40f077c71e68d4320345b1041c890;" +
        "V:4398253fdd99cbdeb3e5994adb6013041b49b10c868de9fed972b929f1b6e76f;" +
        "V:43ff355bce90cd86198b39e323a9eca9f252d4d4a53e33a01785a35514e1ae68;" +
        "L:44774f1ced2b3b374013930929e421640f78f384bd8923a9d156038da586d21f;" +
        "V:4515fc2a4868c5df5f061e72f080cfc4fc20740e819554657658878f72686e2c;" +
        "L:47d798fd71f4a6fd2ff8605aaa1448d04f5a525b4af6365b42697bb96771cd36;" +
        "C:47e1685fb3ad251bae90ea18929132083810fb54c7affbac6723caab646e2f90;" +
        "L:4829e6b51c4e9a4cf5127af34b10dbc2c6a060b4db7d52e53b4b39ead152c3dd;" +
        "V:4a2edb97ed3854a82274bcd31bc1ed9753ae15472e42ff0fbf9cc1a1c6eab87c;" +
        "V:4a4f82864928b82c4ed967f7f91e3f68828892159b3d8e9179b8f90399a87182;" +
        "V:4aa8a521456f90adaf894320696c0b7b270c459b5de526cd3ee7b34eefc84e54;" +
        "V:4be64e43e64da36f50ecb54dc1d3daaa6c9524f61d7e6bdf86ad0a460eb25d03;" +
        "V:4d278469941e505f5dc8bfb611b36606764dee5c44c13d91084d23225121620e;" +
        "V:4d5358e65289bdf2f41e90c1b68ffc762565025fe3dcae13d345ad3d3b9cbce6;" +
        "C:4d84b05a3cd80ef5e93208c9e9133b845753bc368437e966a5d7eb054aa4f6b6;" +
        "V:4e882acda2e3b92237f416d5a0ebd69d226e0988c500535f7371140aa5e7bfa9;" +
        "L:4f49a3c410559436022d565fc7679c8d6f9c4affae71e61215ea5b4537a37745;" +
        "L:4f62cbd9fd7048162b85229ed73a9b405c9867555c0fb9acdb0e984a5bbf88d5;" +
        "L:505bfb0a5fe1a5168978ed041dbc89e8e4073b9478ddaf20451046a141ba48a7;" +
        "L:50bafe63ba897d632e0f1604aa1b01cf3f454f4666173bd6d4a5012813634acf;" +
        "R:50bcff63114988ee8f1a7f006018330bcdd190e84be8dcc5aa134ed5722a3491;" +
        "C:5237770ad23c6a496007c510f17817741946b55a83f8584696afd75b9cf0445d;" +
        "V:526ae300a9861aa2bf14ab38f88ebd66e3c129d53a89d9e87cd1398985626850;" +
        "V:5499453fbf268eabf50f9cce4849cdbd1da1076415c53f61c539c751a78b95c8;" +
        "V:54d0d00f86e37d48d0ece4fbaeca3a58baf0a7c141e6abbca1433774f632c47c;" +
        "L:559d34d8a399219faa0847fbad751123914ff8ea718373ec1ad90f3517ae2c7b;" +
        "V:5afb010b792c58e76db37633051fddfe8b253aa0242c1f19a40c3203d4ef9810;" +
        "C:5d6530c0c90aa6aed0837fd840c8d8d0fab1389c4b4d806aefe701ee62f76abb;" +
        "V:5fc9d51c287e41b3328df1ee083ea50920d9142cc26161ad54736100bcc97664;" +
        "V:604a49709a9fd9c22c730bcd9e93908bcbf6f68d9a8b11c73ada86b40eb0e031;" +
        "L:6141d0fc03ff554df17b8b3fdf6037c5a4c693a5fab7fe3c0c762c174e8b96e7;" +
        "X:62fdead9e29504577f3ed5b9e40e2e447c670c3d64b1c4ff8557b3e19263006a;" +
        "V:6346d4b2043fe3aec6ac9f2fe1922a8a38f2eefde503dc1be8c27dd7991b19d5;" +
        "L:635fd2274b5886bfe79b48ed5882f53abbd7744d495fc832894c05b241285303;" +
        "V:65c63f4db399843a7e05c68818191a9711c806c2032903bf16ec0ef9720b5b9c;" +
        "V:671ece8f2696fedf43b6e0dc2eb59114ac0afc8c4353e6bde87c8859c79b70b8;" +
        "V:6735b72d0acf237fd855eed51d69c71ddeaf0a74f9e0e8f267f71e63b7e28ad6;" +
        "L:685017a36172f7c7421f7c387f9a5f1a96bcba89ad697d16e0dc7f626871ddd7;" +
        "V:6b0b98126fdc54aed8a5ddc718f1d1becefd3b478552f65613471d11fea1b605;" +
        "V:6b506fdfa380cf35c21e31bc41d13f95ffb8c000998ba77ddfcb77859ec5486f;" +
        "V:6cea93dd51d42c4400f88a5939bf70d82840f2e31e7f1420d49e2e04e9a99d5d;" +
        "L:6f49fc698bc1898e7310fe8a748dac03c344339b260863048e71e5e8af89d6f2;" +
        "V:712618bb08ee905d7f7392b16ddec2eb301403294e1476e18907cc0da1d4ee04;" +
        "V:715c409f84e1f3f1dfb05b6f303b24506fe8e10655e8ac4ebca109a9a95a163a;" +
        "V:74cef719c2233e6cba952fb34e56e7e7271f24334c0a0a8f82dc0062431d5bd8;" +
        "V:7572ce11f8c6751537bc5cc878e24d1d771e65c3a92ca6f7db5e6ebdd2b226b2;" +
        "C:7674ce274c7202894154581278c053bef2e0a78fc623fc003753d6b116d0e5fe;" +
        "V:7688722d70816af81f727889d90908b2d3d16395859ae6078c852c6ffec3e643;" +
        "V:76d31bdb05d3b1225bc7ee9a05789a430377744641a856f93aad7a558af248ea;" +
        "V:78dbfababf5b4449d130ff883312f17e83aacccd1efe2d6a12f7822772f0817a;" +
        "V:7955fe21f5c6ed1021f02ec8696c560274e62632feabfdd0d0d92499da25f897;" +
        "V:7a69fc780b5625a5d44354cbc0f0b14ab8bf2485ca24b50c84828ea95539b2ae;" +
        "R:7a9104d8dfd944513a2bd607a7b2bc2ec6f01faff74fe28c088b3c7095ae25d0;" +
        "V:81515a5ce6ff55da231d757cbd7ce85de85355575da2d428bce14146ecc9164c;" +
        "C:81e0eea024688ca7dee6e9d67f040baf4b1d5e79a60284d1161a92d759020581;" +
        "L:8314d7cfebac31267bfb1348d32b8f5cfb47fbafc1dc5705bd6aa546bb9d5206;" +
        "C:8452f2dd6d8145e06fa203bc32a04dc8a4561941af546654b5a7e2a1ac39f4ba;" +
        "C:85e371a30060e055c4f4ef2e3845cf784917c7f6c358c3f4c12b4a0c173dc847;" +
        "L:867548a55759f7d9f801c709923c2d058cded728f9e72e6feab8c2567757c05c;" +
        "L:86f728c88b3440998c555c8ea3d39ad82f929519efb4f6d8e155df7dd6115548;" +
        "V:891544f04b6f47b225640bc4a2f98071c796bd03680e130293601df0483d5b08;" +
        "C:8a46e986f499c98856e4a106d7ac931e1db21503959f0665d8f68c1989dfd568;" +
        "V:8b2071c2760d965d2638f67802521737a1a29056af1397cbc68cdb79ca04c967;" +
        "V:8ddf6cb8a51a894fdf1d3863d6e5f81e5210966c88c3e2674e72a1804ad0cdc9;" +
        "S:962ecbd701834b9fd6b699f66db598132fd4f335d4c586fe4c2b956add82c40e;" +
        "V:967f07e9f1ce47725571e3e1bf35cd71a9cae048bf803e994ddd719d184bde31;" +
        "C:96fc091244b28ea06250bf31bf93cf3ddcf91863a54993ac25d3cf5c7736c631;" +
        "L:996547b5b563e78d4a3a9ac0667172d23cc1af063ed0afb26b1729e448cb0295;" +
        "C:9b46868b83876345d75c43df8abfe2cbb787c01cce289f2e78df193215aca88d;" +
        "V:9d7ed17500c794e6d5f0133d774ad8606c53884fa699784e0b131c82a4c6c2c1;" +
        "L:9f88b2e91e0939c40195cd6800060fd281a1334db7c09ce8f15baa6c1e41fd59;" +
        "V:9ffe44398443b3f6a3a22fcc7b78ed80a670d30dc5eb4d7abeaf851f82986c85;" +
        "C:a00e4906139acc76da7ed1bc0faa44e02a8ad9ad49c0e5329af48ca986b4de7e;" +
        "V:a29358c2bfb6495ccc90950b6fafe036d5861430c22167895c22a7c33327c633;" +
        "V:a2bf66fc04acacbd6ea04e6a20c4f0d2f931a95d50db537078f28eb05a2ed489;" +
        "V:a8774756284c1b2c8d610e75863cc81c23c48a8e37f3e316f64f1f75b4c242e6;" +
        "C:a9308f81766efc35e83dcc7d314937a719855da898ed2318162f28247f8c5a55;" +
        "V:a9fd18b81e9be08c5251f241053ddc5d0f93ee464a9ecde59da05f4ec74cf0b4;" +
        "V:ab722d69dac4b28ee8868bcf04c8c801217039aa8d3ad3c8f186514cfcdd1158;" +
        "V:acc2909a5609d0c008824afd5fb4e083b9cb8f3f41cd7408dd9ab8e8bf421419;" +
        "V:acd1efdd1ec7a7146afc84ed5394c818731f3d779829faddb9247a8986a06887;" +
        "L:ad1b3f0ec983f18804ca23473b868d1a7ce9cfe1bfc034b8725c32bc3d12fb7d;" +
        "L:ad8e2cfd00600f0719edd0dc47adde987c17d747b0a7d2931fe3c9d766b622b2;" +
        "C:b1b0f5e4222867ef1037d984081605e295fa09034ae10497cf6ae6f674a7ecf3;" +
        "V:b29f9f83ca1d8e890d9dbb15c57caf128d4b9877fa0d678adc66aa706861c0d8;" +
        "V:b3afdfd8bfc978e50ec393a81ca8222e2de03a9b80115340d938f3775bc85907;" +
        "C:b698d5032dc52fa3a8d60b5aa739ffc3d7f1ea37b2fa6df0ae1b177da98ddfe9;" +
        "L:b77b673c0e80b71c2840d8ea32b5392f451b011b9059a6a0c1f863256319bd61;" +
        "C:b9e100fc18043efa90d67db49d47a3599253df6831d2bc83747ecef9c5b3eb7f;" +
        "V:bce35f0a6379292483483ff1bb0defa38ab0ab589719dfbb75b399c38a754e6b;" +
        "V:bdb52528f232c8906676769ecc923720802ea30915b7df83dd03e2118867163c;" +
        "C:be35220bfb908403b659241c2c76e3c73ff4d4b3673deae0d79ac95b312f4e2a;" +
        "V:be61b7356077140c368ce783d28f495a1ec1379c02c0da992484118d35915594;" +
        "V:bf2c00db8ebe84afdbd38af95f3a879e5f68b890b8292cdf986ca0216b9bfbfb;" +
        "V:c07203a90a67ff15a15b1088a7c136ddcb724db3d2751f93c93447f36ad8f544;" +
        "C:c0dcc277e73d74ef564698037d2fe2917383cfe3c2c5044b8fcb22f079f68b45;" +
        "V:c25d6d268cc61e49bf59ab5d1b11802cb46c6c22a67850a2d9bae03ae13a5b27;" +
        "V:c2ac5f0e910f42728469d36af60e9fffe15924af217a28d26b5b50a2c2c77795;" +
        "V:c3aa3d2f3e951bdd03dfe6e4b262c95f9e7769201232bd374dabda1242c0c5f8;" +
        "V:c617f39849b5038ca22138819922d33c52c0eeb0f3f12461c3349b4cb79bc4be;" +
        "C:c76e37e7403f9203cd24e3ce258aefd508628e232c8b5053f46ee44cd5345f02;" +
        "L:c7ef07abb57c7eeea69a0ac0508bc4510a3645a47890e52bbb4aef6c27637564;" +
        "V:c9898eaec92a8237cf0c98eb52f0237d821003e56cb74a0b5f84a5416de447bb;" +
        "L:c9b1f6ff7f5b60320346695d56e0876955523ef6739973df141c0b3672182dcc;" +
        "V:ca47d898efd53ea846f665e0101e9874f47da98556c2cc8c2370a8d9b722cdef;" +
        "V:ca9bd2b7cfa1e0d9ca8feb4691301e5bba018b8ac08917b67d1f03bd877921fe;" +
        "V:cad2db7a1b4af336193d314870b37d0541b78ae1fb37d5074badf9dd9dd0362d;" +
        "V:cc5308877ffd9bb7de3c2e17c2c48f16c01c9462c7ee12b3769bc345aa17ec6d;" +
        "V:ccea559ce3da53d9ae7ed67307e109da37fff2ced1c7cd8ab245068476600f8b;" +
        "L:ccebcd7d63d285361da4a6793b3fd1fe9ffae00a71955aed537b8107f56264fb;" +
        "V:cd3bc5b72904f4aaf7b6cf08458b3b33d7f1920adb7dee629f37081904438bf8;" +
        "C:d1a224c5489b43e5523473c95f5af6f4b5a6d42129e60322b0219b5c501cbbf0;" +
        "V:d3dbc77407a376da97626a22a391e8eb58e8a13e362fb1c693fd39bc2961baa5;" +
        "C:d435e39c8b9b5117cda051f41588f01808a1486b36cb2066fbe05b804df32799;" +
        "V:d6662e04b94fd7fcf1e100d2d06a2b964e2ff647189dccc53f127e40c409aff7;" +
        "V:d6f4febd782601d27f593ed1f222b60c00012a6f9196e7f9aea81031bcae2393;" +
        "V:d7225fa0f84f713eedda010fa13ad84d2b62ab302d7bb9b160d959d2e49bfbd5;" +
        "V:d890587b7340776098ca3d6edebbea4a244098a4fb88d0b30b5475fd5ff54ee8;" +
        "P:d9b9e6fe7e9d5b59256455f187dcc627196011735ee623152512647618c88e94;" +
        "X:dc54c5587c528d43075e0b3ccbe1ff4cbe87b21b493f3b0d1b3532482a054767;" +
        "V:de02e3b4fa5664085a4cebd56ccced44506f28666916176966024be606e22dab;" +
        "V:df4839c92de78ec61ac6f07c0bf8c8251dba7fcfc3b8bbc3757a15b74e21aed9;" +
        "V:e0e886b2a084558eda7a0522a991f1325b1be9599b7dbbb88b8d1f06cd9caf92;" +
        "V:e112838d48d50a9795dafb1a9d4e7c4677d1c18f0b6faec71392da4a67fba8e1;" +
        "L:e2eb8c1b133b85c0495dc61b93bb0abddf3e6a1613d39ad650d92927eac945e8;" +
        "L:e6bb6103092bb616f949a2b7a948bde8fb7273b4d357303f18f4180e436aa51d;" +
        "C:e75eeba26d8239c37f641f96a2a52a4f86f638798c87da57411f4850d06599ac;" +
        "L:e7aad131fe8c84a555c73a76fd363fb7b6bd081f3911f64169100dedba107c2b;" +
        "X:e8575458fddd6229d9109ef47d0966c7fc6982ece415458bd5b1f0c35a2c4fea;" +
        "V:eb7779ffc22b414849536d9f1fd0c447bfb6382f4aa5934e6f4e1debad243205;" +
        "L:ecca0330190e3671b5710d1e1bde955d43d898019f06007d3c05bd262a3b550a;" +
        "V:ed158b4f65b501d192626d451f50e38be1fc1bbf2fab5d1e0b0be8449139a8b4;" +
        "L:ee88ec1ef6b5a4d2719da0180e764b5d136f694418f6d13861b7d9394f182efd;" +
        "V:f01897c6a23c98a52f076c85c43f8ea471ae867569d69d806a69d4947cda3460;" +
        "L:f0c8a4aceb6ffe595e2e9d24e47e1cd61b2394bbb9df068dd83947494c2324b3;" +
        "V:f449f3d7d29b860ccf1e69c793b9c88e991172739018b9a040f35215bdc08555;" +
        "V:f68a147df79f45078451ac46bf690e21519a3d75aec0a7f79e4a2df461e86880;" +
        "H:f9fd3bb1f2fd1e23f1445749f51c4e89e084b73be4522b1f96c17fab45d8b246;" +
        "C:fa67ac7b58331d68295e1e8aee595d1233f674c5e3bfd998683e76a5d8892913;" +
        "V:faec2fd0ce09162a170ed27b8f4f2825298e28428b3efbfb42e6e9ae014fb4ee;" +
        "V:fb4eae25710c5eccd08abe49044991f9070d530e10fa3a77f9947ea0aad8a188;" +
        "C:fbc9ee156f6f841db8ea4b79126802aedc9537ea9dd1d2bc3662407d5e64fe65;" +
        "F:fcaf95dfa5435cf7ac607dbf97d6851549f00ff9615fbcfeebbadf3be4e8f5cb;" +
        "X:fcc16d44fbd78eed0ea098286e69f8f6bf0bf8a8f28ea363d7e9ce8a5aadb136;" +
        "C:fd11f5272f3b507151b1ac22472079c2be792f3080a9d99c43774dcb7f2aab1c;" +
        "V:ff1856615c2eece5c32ffb112b90cb51729717cf14dbd834fdd1f57b51c24c10";

    private static final String FIREBASE_RAW =
        "android-firebase-ws;atlas-flow-703e5;buckridge-c2b8d;devtols;fir-f9c5f;fucker-eea7a;fyyilk-8b522;" +
        "lizardtm-31cdf;mad-sal-d275e;madproject-ea758;matinlurd;metii-v3;miki-8f9a6;mrherodot-cd996;my-alderx-project;" +
        "netixv2-1d45a;new-limofilm-app-fda04;news-c6454;secendapp-39638;skyx-9442e;spider-2efce;v5-remote-release;" +
        "velora-7f23e;vnisi-feec9;xproject-9cb86;zirex-a9823";

    private static final String FCM_NUMBERS_RAW =
        "168087851139;284874448559;303587668316;700825977304;835792491961;893944704740;996486729181";

    private static final String IPS_RAW =
        "C:103.77.224.22;P:109.205.211.14;X:138.124.102.163;L:156.253.5.175;V:159.223.209.173;L:171.22.114.131;" +
        "R:185.163.126.199;L:185.179.152.144;C:193.148.253.128;V:202.133.88.163;X:213.176.28.76;U:45.153.34.48;" +
        "X:81.168.119.37;U:91.107.138.215;U:91.107.253.225";

    private static final String TG_BOTS_RAW =
        "L:6857468068;U:6561558026;U:7153492418";

    private static final String WALLETS_RAW =
        "TON:0:e54ea6fe79beb3cf0c8f3748e1f8ed7fe4096985ff587ed02b66f3aabe3cdb7a;TRON:TBcRmK2nJznAUnJNJcDkmhBF9dE73U4y5w;" +
        "TRON:TBroGAdkG95qre8mPr6J6dZQxABHXJ56Fc;TRON:TDqSQPB3hTAoREsRQNkMdD19dxPeynWkJw;" +
        "TRON:TEJTJCGLtPGkviJp4SYvD6xFo5C1xEAqn8;TRON:TEWBwp93SdvoK7JyH3tzbgaJ4usG51Kcs9;" +
        "TRON:TEkYT8ePrrv8TAaYNSYs3UY3wLSrXzYNAg;TRON:THfWQoPzzw2oxHDrKtNKMCn1LqPmdxHARp;" +
        "TRON:TKeJiZw1rYyg9QRPdvKpLb3gyA2DQYDLcF;TRON:TKxPGFzbGc6oSorPRuRBNV1zXw83fvSB8n;" +
        "TRON:TLAcUrcCijuj9CN4visT2zoMpgqLYSvFxe;TRON:TLy9v61iNe4BV1yAFKMwpZzqewGY8xjUGn;" +
        "TRON:TPNBt9tkJj1TReCUY8THyibycRi8HKjC4Z;TRON:TPukCtMVBFuQqtY2Ut3kxcGMH2qsPxKGiM;" +
        "TRON:TSxG3Z8Qaf6gWK7uH6t9KL2KFhf7ntPWEN;TRON:TV4Tc5WX9SMfrw5SP1W3rZabLe8uvg1pob;" +
        "TRON:TWehmuU4DZAmHWLYkK7QC2rFY999yiCU6j;TRON:TWiBM7ZoyzKDWgajjr5xpWHPXviRX7tQFy;" +
        "TRON:TZ7tKa6mBnX6Y1m6N1GjArkp9h62YpbsgE;TON:UQA9gpVPYcaX4xirO-BXS2g1nTmbrrT7WlzM4Fs1KiXtBnPA;" +
        "TON:UQAU5pcubxPDxZYRZu6muICQEdNZICW1ZNoeyN0fRQP0eBjc;TON:UQCDDykPjHW2X2JPyzPHWjZ2kcAf6yQIF4kRaEnnTf2sxh7R;" +
        "TON:UQD6Z3bc_1vwlng7rse4qU0cXtG_iqOf3kHaTlH640zsoe0r;TON:UQDodWsibp4VfLBYwFLIgDnW1gbTIBkHH_5kk00jdBPbeMIG";

    private static final List<String> FIREBASE_LIST = Collections.unmodifiableList(Arrays.asList(FIREBASE_RAW.split(";")));
    private static final List<String> FCM_NUMBERS_LIST = Collections.unmodifiableList(Arrays.asList(FCM_NUMBERS_RAW.split(";")));
    private static final List<String> WALLET_ENTRIES = Collections.unmodifiableList(Arrays.asList(WALLETS_RAW.split(";")));
    private static final List<String> TG_BOT_ENTRIES = Collections.unmodifiableList(Arrays.asList(TG_BOTS_RAW.split(";")));
    private static final java.util.Map<String, Character> IP_MAP;

    static {
        java.util.Map<String, Character> ips = new java.util.HashMap<>();
        for (String item : IPS_RAW.split(";")) {
            if (item.length() > 2 && item.charAt(1) == ':') {
                ips.put(item.substring(2), item.charAt(0));
            }
        }
        IP_MAP = Collections.unmodifiableMap(ips);
    }

    private MalvoraThreatFeed() {}

    public static int domainCount() {
        return countSemi(DOMAINS_RAW);
    }

    public static int packageCount() {
        return countSemi(PACKAGES_RAW);
    }

    public static int apkCount() {
        return countSemi(APKS_RAW);
    }

    public static int firebaseCount() {
        return FIREBASE_LIST.size();
    }

    public static int fcmNumberCount() {
        return FCM_NUMBERS_LIST.size();
    }

    public static int ipCount() {
        return IP_MAP.size();
    }

    public static int telegramBotCount() {
        return TG_BOT_ENTRIES.size();
    }

    public static int walletCount() {
        return WALLET_ENTRIES.size();
    }

    private static int countSemi(String s) {
        if (s.isEmpty()) return 0;
        int n = 1;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == ';') n++;
        }
        return n;
    }

    private static String familyLabel(char code) {
        switch (code) {
            case 'V': return "Velora / Vision";
            case 'L': return "Lebeka";
            case 'C': return "CatX";
            case 'Z': return "Zirex (دولت‌یار)";
            case 'F': return "funytun";
            case 'S': return "Spider RAT";
            case 'X': return "xnotice / Netix";
            case 'M': return "MadRAT";
            case 'R': return "SRLive";
            case 'H': return "ShadThief";
            case 'P': return "XPhantom";
            case 'K': return "Kivi";
            case 'D': return "devixor";
            default: return "فیشینگ / بدافزار شناخته‌شده";
        }
    }

    /**
     * Appends all deduplicated MALVORA indicators into the bundled threat list.
     */
    public static void appendIndicators(List<OfflineThreatList.Indicator> target) {
        Set<String> seen = new HashSet<>();
        for (OfflineThreatList.Indicator existing : target) {
            seen.add(existing.type + "|" + existing.value);
        }
        appendEncoded(target, seen, "domain", DOMAINS_RAW,
            "دامنهٔ شناخته‌شدهٔ بدافزار/فیشینگ فارسی (خانواده: ");
        appendEncoded(target, seen, "package", PACKAGES_RAW,
            "شناسه بستهٔ تکراری بیلدر بدافزار (خانواده: ");
        appendEncoded(target, seen, "apk", APKS_RAW,
            "هش SHA-256 نمونهٔ بدافزار اندرویدی (خانواده: ");
    }

    private static void appendEncoded(
        List<OfflineThreatList.Indicator> target,
        Set<String> seen,
        String type,
        String raw,
        String notePrefix
    ) {
        int start = 0;
        int len = raw.length();
        while (start < len) {
            int end = raw.indexOf(';', start);
            if (end < 0) end = len;
            if (end - start > 2 && raw.charAt(start + 1) == ':') {
                char code = raw.charAt(start);
                String val = raw.substring(start + 2, end);
                String key = type + "|" + val;
                if (seen.add(key)) {
                    target.add(new OfflineThreatList.Indicator(
                        type,
                        val,
                        ATTRIBUTION + " · " + SNAPSHOT_DATE,
                        "high",
                        notePrefix + familyLabel(code) + ")."
                    ));
                }
            }
            start = end + 1;
        }
    }

    /**
     * Searches raw text/resources.arsc bytes (ASCII/UTF-8) for any of the 26 known malicious
     * Firebase project IDs or 7 numeric FCM project numbers using strict boundary checks to
     * avoid false positives.
     */
    public static String matchFirebaseProject(String text) {
        if (text == null || text.length() < 6) return null;
        String lower = text.toLowerCase(Locale.ROOT);
        for (int i = 0; i < FIREBASE_LIST.size(); i++) {
            String id = FIREBASE_LIST.get(i);
            int idx = lower.indexOf(id);
            while (idx >= 0) {
                boolean leftOk = idx == 0 || !isIdChar(lower.charAt(idx - 1));
                int end = idx + id.length();
                boolean rightOk = end >= lower.length() || !isIdChar(lower.charAt(end));
                if (leftOk && rightOk) {
                    return id;
                }
                idx = lower.indexOf(id, idx + 1);
            }
        }
        boolean hasFirebaseContext = lower.contains("firebase")
            || lower.contains("appspot.com")
            || lower.contains("gcm_defaultsenderid");
        for (int i = 0; i < FCM_NUMBERS_LIST.size(); i++) {
            String num = FCM_NUMBERS_LIST.get(i);
            if (lower.contains("1:" + num + ":android:")) {
                return num;
            }
            if (hasFirebaseContext) {
                int idx = lower.indexOf(num);
                while (idx >= 0) {
                    boolean leftOk = idx == 0 || !isIdChar(lower.charAt(idx - 1));
                    int end = idx + num.length();
                    boolean rightOk = end >= lower.length() || !isIdChar(lower.charAt(end));
                    if (leftOk && rightOk) {
                        return num;
                    }
                    idx = lower.indexOf(num, idx + 1);
                }
            }
        }
        return null;
    }

    /**
     * Matches an exact curated MALVORA malicious IPv4 C2 host (stripping optional :port).
     * Returns a Persian description or null.
     */
    public static String matchMaliciousIp(String host) {
        if (host == null) return null;
        String ip = host.trim();
        if (ip.isEmpty() || ip.startsWith("[")) return null;
        int colon = ip.indexOf(':');
        if (colon > 0) {
            ip = ip.substring(0, colon);
        }
        Character code = IP_MAP.get(ip);
        if (code == null) return null;
        return "نشانی IP شناخته‌شدهٔ سرور بدافزار (خانواده: " + familyLabel(code.charValue()) + ")";
    }

    /**
     * Matches any of the 3 known MALVORA Telegram exfiltration bot IDs inside DEX/text strings
     * (case-insensitive "bot<ID>" followed by ':' or non-digit boundary).
     */
    public static String matchTelegramExfilBot(String text) {
        if (text == null || text.length() < 13) return null;
        String lower = text.toLowerCase(Locale.ROOT);
        for (int i = 0; i < TG_BOT_ENTRIES.size(); i++) {
            String entry = TG_BOT_ENTRIES.get(i);
            if (entry.length() <= 2 || entry.charAt(1) != ':') continue;
            char code = entry.charAt(0);
            String id = entry.substring(2);
            String needle = "bot" + id;
            int idx = lower.indexOf(needle);
            while (idx >= 0) {
                int end = idx + needle.length();
                boolean rightOk = end >= lower.length()
                    || lower.charAt(end) == ':'
                    || !isDigit(lower.charAt(end));
                if (rightOk) {
                    return "tg-bot:" + id + " (" + familyLabel(code) + ")";
                }
                idx = lower.indexOf(needle, idx + 1);
            }
        }
        return null;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    /**
     * Searches text or QR payload for known scammer TRON/TON crypto wallet addresses
     * published by MALVORA / Webamooz. Returns "CHAIN:address" or null.
     */
    public static String matchCryptoWallet(String text) {
        if (text == null || text.length() < 26) return null;
        for (int i = 0; i < WALLET_ENTRIES.size(); i++) {
            String entry = WALLET_ENTRIES.get(i);
            int colon = entry.indexOf(':');
            if (colon <= 0 || colon >= entry.length() - 1) continue;
            String addr = entry.substring(colon + 1);
            int idx = text.indexOf(addr);
            if (idx >= 0) {
                boolean leftOk = idx == 0 || !isWalletChar(text.charAt(idx - 1));
                int end = idx + addr.length();
                boolean rightOk = end >= text.length() || !isWalletChar(text.charAt(end));
                if (leftOk && rightOk) {
                    return entry;
                }
            }
        }
        return null;
    }

    private static boolean isIdChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    }

    private static boolean isWalletChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
    }
}
