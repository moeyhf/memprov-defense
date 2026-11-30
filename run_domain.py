"""Explicit domain dispatch; the existing email entry point is unchanged."""
import argparse,sys


def main():
    parser=argparse.ArgumentParser(add_help=False)
    parser.add_argument('--domain',choices=['email','slack'],default='email')
    selected,remaining=parser.parse_known_args()
    sys.argv=[sys.argv[0],*remaining]
    if selected.domain=='email':
        from run import main as execute
    else:
        from run_slack import main as execute
    execute()


if __name__=='__main__':main()
