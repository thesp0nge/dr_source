import subprocess

def render(value):
    subprocess.run(['/bin/echo', '--', value])
