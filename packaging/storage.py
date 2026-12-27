#!/usr/bin/python3
"""Offline administration. Use the manager identity and an independent checkpoint."""
import argparse, fcntl, hashlib, json, os, sqlite3, tempfile
from contextlib import closing
from pathlib import Path

def validate(db, checkpoint):
    version=db.execute('pragma user_version').fetchone()[0]
    if version not in (1,2) or db.execute('pragma integrity_check').fetchall()!=[('ok',)]:
        raise ValueError('incompatible or corrupt database')
    columns = {
        'traffic':'at,flow,body', 'metadata':'key,value', 'versions':'version,body',
        'migrations':'kind,previous,target,backup,outcome', 'previews':'id,body',
        'approved':'input,id,expected,approved_at', 'suggestions':'id,input,review',
        'runs':'version,report,created',
    }
    if version==2:
        columns['reviews']='id,body'
    for table, fields in columns.items():
        db.execute(f'select {fields} from {table} limit 0')
    if db.execute('pragma foreign_key_check').fetchone():
        raise ValueError('broken database references')
    previous=''
    for i,(seq,body,digest) in enumerate(db.execute('select seq,body,digest from audit order by seq'),1):
        obj=json.loads(body)
        if (seq!=i or obj['previous']!=previous or obj['seq']!=i or
            hashlib.sha256(body.encode()).hexdigest()!=digest):
            raise ValueError('audit mismatch')
        previous=digest
    if previous!=checkpoint:
        raise ValueError('guard checkpoint mismatch')

def copy(source,target,checkpoint):
    with closing(sqlite3.connect(source.as_uri()+'?mode=ro',uri=True)) as src:
        validate(src,checkpoint)
        with closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            validate(dst,checkpoint)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('action',choices=['backup','migrate','restore'])
    parser.add_argument('admin',type=Path)
    parser.add_argument('backup',type=Path)
    parser.add_argument('checkpoint')
    args=parser.parse_args()
    os.umask(0o077)
    admin=args.admin.absolute()
    if not os.getuid() or admin.stat().st_uid!=os.getuid() or admin.stat().st_mode & 0o077:
        parser.error('run as unprivileged owner of private management directory')
    live=admin/'admin.sqlite'
    backup=args.backup.absolute()
    with (admin/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if any(Path(str(live)+suffix).exists() for suffix in ['-wal','-shm','-journal']):
            parser.error('recover SQLite journals before maintenance')
        if args.action!='restore':
            backup.touch(exist_ok=False,mode=0o600)
            copy(live,backup,args.checkpoint)
            if args.action=='backup': return
        with tempfile.TemporaryDirectory(dir=admin) as tmp:
            stage=Path(tmp)/'candidate'
            copy(backup,stage,args.checkpoint)
            if args.action=='migrate':
                with closing(sqlite3.connect(stage)) as db:
                    with db:
                        db.execute('CREATE INDEX traffic_flow_time ON traffic(flow,at)')
                        db.execute("INSERT INTO migrations VALUES('traffic index',?,?,NULL,'installed')",(db.execute('pragma user_version').fetchone()[0],)*2)
                    validate(db,args.checkpoint)
            os.replace(stage,live)
            fd=os.open(admin,os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)

if __name__=='__main__':
    main()
