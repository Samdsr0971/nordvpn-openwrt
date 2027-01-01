'use strict';
'require view'; 'require fs'; 'require ui';
return view.extend({
 render: function() {
  var token=E('input',{type:'password',placeholder:'Access token (my.nordaccount.com)',style:'width:420px'});
  var country=E('input',{type:'text',value:'DE',style:'width:80px'});
  var proto=E('select',{},[E('option',{value:'nordlynx'},'NordLynx (WireGuard)'),E('option',{value:'openvpn'},'OpenVPN UDP')]);
  var log=E('pre',{style:'white-space:pre-wrap'},'...');
  function run(args){ log.textContent='...'; return fs.exec('/usr/bin/nordctl',args).then(function(r){log.textContent=(r.stdout||'')+(r.stderr||'');}).catch(function(e){log.textContent=''+e;}); }
  run(['status']);
  return E('div',{},[
   E('h2',{},'NordVPN'),
   E('p',{},'Login with access token, pick country + protocol, connect. LAN traffic is routed via tunnel (NAT).'),
   E('div',{},[token,' ',E('button',{class:'btn cbi-button-action',click:function(){run(['login',token.value]);}},'Login')]),
   E('div',{style:'margin-top:10px'},['Country code: ',country,' Protocol: ',proto,' ',
     E('button',{class:'btn cbi-button-positive',click:function(){run(['connect',country.value,proto.value]);}},'Connect'),' ',
     E('button',{class:'btn cbi-button-negative',click:function(){run(['disconnect']);}},'Disconnect'),' ',
     E('button',{class:'btn',click:function(){run(['status']);}},'Status')]),
   E('h3',{},'Log'), log
  ]);
 }
});
