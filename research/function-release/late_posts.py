"""A late honest post during validity lets a two-polynomial order through
(PROOF.md section 7, "Late posts"). Run: python3 -I late_posts.py"""
import sys; sys.dont_write_bytecode=True
import os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from frel import *
P=8191
def order(): return Raw([0,1,0,0],0,split=(3,),alt=([0,0,0,1],2))
# honest validator 3 was dealt another polynomial; its posts are late during validity
for late in (False,True):
    E=Engine(4,1,P,2,seed=3)
    if late: E.faults={3:"silent"}
    res=Result(); d=E.deal(0,order()); print("late" if late else "on time", "->", E.validity(res,d))
    if late:
        lam=lagrange_basis((0,2),P)[0]
        ratio=poly_eval(lam,4,P)*pow(poly_eval(lam,3,P),P-2,P)%P
        for name,how in (("V4 backs first",None),("V4 backs second",lambda l,i,sh:(sh.eval(i)+sh.off[2]*ratio)%P)):
            E.faults={4:how} if how else {}
            print(name,[E.open_full((name,k),d.e[k])[0] for k in range(4)])
