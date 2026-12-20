import subprocess

def commit_count(repo='.'):
    out = subprocess.run(['git', '-C', repo, 'rev-list', '--count', 'HEAD'], capture_output=True, text=True, check=True)
    return int(out.stdout.strip())
