import hashlib,sys
DIGESTS={'1': 'f01129fa07e64441e1003bf054ef1515c0393bfa57cb9b55e5d0527eff20fdd5', '2': '49f474773b20edc321392ebed01cf01cc777ee5e3d2815b6dbcb4c08618ed663', '3': 'f6cb8b959c355440ccfab5809e39189f3419c3753d36db80c73bb9e0763a5c42'}
if len(sys.argv)!=3 or sys.argv[1] not in DIGESTS:
    raise SystemExit('Usage: python check_flag.py 1|2|3 YOUR_FLAG')
ok=hashlib.sha256(sys.argv[2].encode()).hexdigest()==DIGESTS[sys.argv[1]]
print('Correct. Now explain the evidence.' if ok else 'Not yet. Check spelling and the fixture.')
raise SystemExit(0 if ok else 1)
