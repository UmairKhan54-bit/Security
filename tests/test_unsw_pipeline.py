import pandas as pd
import pytest
from src.unsw_pipeline import audit_frame, feature_frame, prepare_labels

def sample():
    return pd.DataFrame({"id":[1,2,3,4],"dur":[1.,2.,3.,4.],"proto":["tcp","udp","tcp","icmp"],"sbytes":[10,20,30,40],"label":[0,1,0,1],"attack_cat":["Normal","DoS","Normal","DoS"]})

def test_excludes_target_attack_category_and_id():
    x,y=feature_frame(sample())
    assert list(y)==[0,1,0,1]
    assert not {"label","attack_cat","id"}.intersection(x.columns)

def test_invalid_target_rows_are_filtered():
    frame=sample(); frame.loc[0,"label"]=7
    cleaned = prepare_labels(frame)
    assert len(cleaned) == 3
    assert cleaned["label"].tolist() == [1, 0, 1]

def test_empty_audit_rejected():
    with pytest.raises(ValueError,match="empty"): audit_frame(pd.DataFrame())

def test_audit_reports_duplicates_and_missing():
    frame=sample(); frame.loc[3,"sbytes"]=None; frame=pd.concat([frame,frame.iloc[[0]]],ignore_index=True)
    report=audit_frame(frame)
    assert report["rows"]==5 and report["duplicate_rows"]==1
    assert report["missing_values"]["sbytes"]==1
