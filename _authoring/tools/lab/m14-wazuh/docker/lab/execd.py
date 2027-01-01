# lab helper: runs the command it is sent, in the manager container (stands in for sshd, which the image lacks)
import socketserver,subprocess,struct
class H(socketserver.StreamRequestHandler):
    def handle(s):
        n=struct.unpack('>I',s.rfile.read(4))[0]; cmd=s.rfile.read(n).decode()
        n=struct.unpack('>I',s.rfile.read(4))[0]; inp=s.rfile.read(n)
        p=subprocess.run(['bash','-c',cmd],input=inp,stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd='/home/wazuh-user')
        for b in (p.stdout,p.stderr): s.wfile.write(struct.pack('>I',len(b))+b)
        s.wfile.write(struct.pack('>I',p.returncode & 0xffffffff))
class S(socketserver.ThreadingTCPServer): allow_reuse_address=True; daemon_threads=True
S(('0.0.0.0',2222),H).serve_forever()
