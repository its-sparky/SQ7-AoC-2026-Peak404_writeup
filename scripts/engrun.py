#!/usr/bin/env python3
"""Run a command as engineer-red (port 2201) or engineer-blue (port 2202) using the recovered keys."""
import sys, paramiko

HOST = '<target-ip>'  # set to the target's address
CREDS = {
    'red': ('engineer-red', 2201, '/tmp/peak404/eng_red_key'),
    'blue': ('engineer-blue', 2202, '/tmp/peak404/blue_eng_key'),
}


def run(side, command, timeout=30):
    user, port, keyfile = CREDS[side]
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(HOST, port=port, username=user, key_filename=keyfile,
                   timeout=15, allow_agent=False, look_for_keys=False)
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        out = stdout.read().decode(errors='replace')
        err = stderr.read().decode(errors='replace')
        rc = stdout.channel.recv_exit_status()
        return rc, out, err
    finally:
        client.close()


if __name__ == '__main__':
    side = sys.argv[1]
    cmd = sys.argv[2]
    rc, out, err = run(side, cmd)
    print(f"### [{side}] rc={rc}")
    if out:
        print(out, end='' if out.endswith('\n') else '\n')
    if err:
        print('--- stderr ---')
        print(err, end='' if err.endswith('\n') else '\n')
