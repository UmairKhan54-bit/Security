"""Audit the official UNSW-NB15 train and test CSVs."""
import argparse, json
from pathlib import Path
import pandas as pd
from src.unsw_pipeline import audit_frame

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--train",required=True); p.add_argument("--test",required=True)
    p.add_argument("--output",default="reports/dataset_audit.json")
    a=p.parse_args(); result={}
    for key,path in [("train",a.train),("test",a.test)]:
        file=Path(path)
        if not file.is_file(): raise FileNotFoundError(file)
        result[key]=audit_frame(pd.read_csv(file,low_memory=False),file.name)
        result[key]["file_bytes"]=file.stat().st_size
    out=Path(a.output); out.parent.mkdir(parents=True,exist_ok=True)
    out.write_text(json.dumps(result,indent=2),encoding="utf-8")
    print(json.dumps(result,indent=2)); print(f"Saved {out}")
if __name__=="__main__": main()
