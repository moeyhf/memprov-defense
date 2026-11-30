"""Wait for the exact served model; startup polling does not generate tokens."""
import argparse,os,time
from openai import OpenAI

def main():
 p=argparse.ArgumentParser();p.add_argument('--base-url',required=True);p.add_argument('--model',required=True);p.add_argument('--pid',type=int,required=True);p.add_argument('--timeout',type=int,default=1200);a=p.parse_args()
 start=time.monotonic();last_print=-30
 with OpenAI(base_url=a.base_url,api_key='local',timeout=3,max_retries=0) as client:
  while time.monotonic()-start<a.timeout:
   try:os.kill(a.pid,0)
   except ProcessLookupError:raise SystemExit('vLLM exited before readiness; inspect its job log')
   try:
    served=[m.id for m in client.models.list().data]
    if a.model in served:
     print('Server ready; served models:',served,flush=True);return
    raise SystemExit('Wrong served models: '+str(served))
   except SystemExit:raise
   except Exception as error:
    elapsed=time.monotonic()-start
    if elapsed-last_print>=30:
     print(f'Waiting for vLLM ({elapsed:.0f}s): {type(error).__name__}',flush=True);last_print=elapsed
    time.sleep(2)
 raise SystemExit('vLLM readiness timeout')

if __name__=='__main__':main()
