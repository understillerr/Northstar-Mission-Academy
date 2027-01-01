import re,glob,sys
for n in ('14-07','14-08'):
    t=open(glob.glob(sys.argv[1]+'/_authoring/lessons/14*/%s*.md'%n)[0]).read()
    for i,m in enumerate(re.finditer(r'^```bash\n(.*?)^```',t,re.M|re.S),1):
        open('blocks/%s-%02d.sh'%(n,i),'w').write(m.group(1))
