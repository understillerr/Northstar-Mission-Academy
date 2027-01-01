#!/bin/bash
# the same log lines through the real wazuh-logtest and through try_rules.py
cd ${RUN:-$HOME/wazuh-run}; mkdir -p cmp; cp out/m14depth/{test.log,spray.log,nsportal_decoders.xml,nsportal_rules.xml} cmp/
T=${TRY:?path of files/try_rules.py}
L='portal01 nsportal[2211]:'
{ for s in $(seq 10 29); do echo "Dec  3 06:30:$s $L auth result=fail user=jlee src=198.51.100.77 method=password"; done; } > cmp/twenty.log
{ for s in 1 2 3 4 5; do echo "Dec  3 06:30:0$s $L auth result=fail user=jlee src=198.51.100.77 method=password"; done; echo "Dec  3 06:30:09 $L auth result=fail user=jlee src=198.51.100.78 method=password"; echo "Dec  3 06:30:10 $L auth result=locked user=jlee src=198.51.100.78 method=password"; echo "Dec  3 06:30:10 $L admin action=delete_user user=jlee src=1.2.3.4 rows=99999"; echo "Dec  3 06:30:10 $L admin action=export_users user=jlee src=1.2.3.4 rows=999"; echo "Dec  3 06:30:10 $L admin action=export_users user=jlee src=1.2.3.4 rows=1000"; echo "Dec  3 06:30:10 $L hello"; } > cmp/mixed.log
sed 's#<same_srcip />#<same_srcuser />#; s#from \$(srcip) within#for $(srcuser) within#' cmp/nsportal_rules.xml > cmp/rules-by-user.xml
sed 's#<action>export_users</action>#<action>^export_users$</action>#' cmp/nsportal_rules.xml > cmp/rules-broken.xml
real(){ docker exec -i mgr bash -c 'cat > /var/ossec/etc/rules/nsportal_rules.xml' < cmp/$1; docker exec -i mgr /var/ossec/bin/wazuh-logtest < cmp/$2 2>&1; }
for r in nsportal_rules.xml rules-by-user.xml rules-broken.xml; do for l in test.log spray.log twenty.log mixed.log; do
 real $r $l > cmp/real-$r-$l.txt
 grep -E "^\s+id: |^\s+level: |^\s+description: " cmp/real-$r-$l.txt | paste - - - | sed -E "s/\s+id: '([0-9]+)'\s+level: '([0-9]+)'\s+description: '(.*)'/\1 \2 \3/" > cmp/a
 python3 $T cmp/nsportal_decoders.xml cmp/$r cmp/$l | sed -E 's/^ *[0-9]+  ([0-9]+)  level ([0-9]+)  /\1 \2 /' > cmp/b
 diff cmp/a cmp/b > cmp/d && echo "same: $r $l ($(wc -l < cmp/a) lines)" || { echo "DIFF: $r $l"; head -20 cmp/d; }
done; done
docker exec -i mgr bash -c 'cat > /var/ossec/etc/rules/nsportal_rules.xml' < cmp/nsportal_rules.xml
