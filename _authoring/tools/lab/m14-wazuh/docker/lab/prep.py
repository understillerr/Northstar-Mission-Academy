import re,sys
p='/var/ossec/etc/ossec.conf'; s=open(p).read()
def sect(tag,a,b):
    global s
    s=re.sub(r'(<%s>.*?)%s'%(tag,a),lambda m:m.group(1)+b,s,count=1,flags=re.S)
sect('rootcheck','<disabled>no</disabled>','<disabled>yes</disabled>')
sect('sca','<enabled>yes</enabled>','<enabled>no</enabled>')
if sys.argv[1]=='mgr':
    sect('syscheck','<disabled>no</disabled>','<disabled>yes</disabled>')
    sect('vulnerability-detection','<enabled>yes</enabled>','<enabled>no</enabled>')
    sect('indexer','<enabled>yes</enabled>','<enabled>no</enabled>')
    s=re.sub(r'  <localfile>.*?</localfile>\n','',s,flags=re.S)
    s=s.replace('<update_check>yes','<update_check>no')
open(p,'w').write(s)
