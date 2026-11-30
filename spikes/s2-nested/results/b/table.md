| case | kind | pass | both Direct at ms (min/med/max) | loss per run, both ways (min/med/max) | in flight via relay, both ways | runs with loss <= 2 x in flight | longest TCP stall ms (A, B) | endpoint changes per run | upgrade pass counting a roamed real address |
|---|---|---|---|---|---|---|---|---|---|
| nat-netem-idle | upgrade | 20/20 | 16.8/17.4/18.2 | - | - | - | - | 2.0 | 20/20 |
| nat-netem-idle | fallback | 20/20 | - | - | - | - | - | 5.5 | - |
| nat-netem-tcpbulk | upgrade | 20/20 | 15.7/16.2/19.4 | - | - | - | 220, 260 | 2.0 | 20/20 |
| nat-netem-tcpbulk | fallback | 20/20 | - | - | - | - | 180, 180 | 8.2 | - |
| nat-netem-udpbulk | upgrade | 20/20 | 15.7/16.2/19.4 | 205/209/213 | 200.7 to 201.0 | 20 | - | 2.0 | 20/20 |
| nat-netem-udpbulk | fallback | 20/20 | - | 185/201/220 | 200.7 to 200.9 | 20 | - | 6.6 | - |
| nat-unshaped-idle | upgrade | 20/20 | 7.9/8.1/8.9 | - | - | - | - | 2.0 | 20/20 |
| nat-unshaped-idle | fallback | 20/20 | - | - | - | - | - | 5.4 | - |
| nat-unshaped-tcpbulk | upgrade | 0/20 | 7.4/8.3/305.2 | - | - | - | 660, 630 | 2.25 | 20/20 |
| nat-unshaped-tcpbulk | fallback | 20/20 | - | - | - | - | 30, 20 | 6.6 | - |
| nat-unshaped-udpbulk | upgrade | 20/20 | 7.7/8.1/10.2 | 8/10/12 | 0.6 to 1.2 | 0 | - | 2.0 | 20/20 |
| nat-unshaped-udpbulk | fallback | 20/20 | - | 117/128/140 | 0.6 to 1.1 | 0 | - | 5.4 | - |
| netem-idle | upgrade | 20/20 | 15.6/16.5/16.8 | - | - | - | - | 2.0 | 20/20 |
| netem-idle | fallback | 20/20 | - | - | - | - | - | 3.1 | - |
| netem-idle | oneway | 1/20 | - | - | - | - | - | 6.35 | - |
| netem-idle | nopin | 20/20 | 15.3/16.4/17.8 | - | - | - | - | 2.0 | 20/20 |
| netem-ping10 | upgrade | 20/20 | 16.5/17.7/19.1 | 0/1/2 | 1.0 to 1.0 | 20 | - | 2.0 | 20/20 |
| netem-ping10 | fallback | 20/20 | - | 0/0/4 | 1.0 to 1.0 | 15 | - | 7.5 | - |
| netem-ping10 | oneway | 20/20 | - | 12/13/16 | 1.0 to 1.0 | 0 | - | 8.9 | - |
| netem-ping10 | nopin | 20/20 | 16.2/16.8/17.1 | 0/0/0 | 1.0 to 1.1 | 20 | - | 4.2 | 20/20 |
| netem-tcpbulk | upgrade | 20/20 | 15.6/16.2/17.2 | - | - | - | 270, 350 | 2.0 | 20/20 |
| netem-tcpbulk | fallback | 20/20 | - | - | - | - | 160, 150 | 11.2 | - |
| netem-tcpbulk | oneway | 20/20 | - | - | - | - | 2420, 1240 | 7.0 | - |
| netem-tcpbulk | nopin | 9/20 | 15.5/21.2/68.9 | - | - | - | 90, 100 | 26.8 | 9/20 |
| netem-udpbulk | upgrade | 20/20 | 15.8/16.6/19.3 | 208/210/212 | 200.6 to 201.3 | 20 | - | 2.0 | 20/20 |
| netem-udpbulk | fallback | 20/20 | - | 189/200/220 | 200.7 to 200.8 | 20 | - | 8.1 | - |
| netem-udpbulk | oneway | 20/20 | - | 1279/2461/2474 | 200.7 to 201.0 | 0 | - | 7.3 | - |
| netem-udpbulk | nopin | 0/20 | 15.6/23.1/67.9 | 0/0/0 | 200.7 to 201.2 | 20 | - | 1.0 | 0/20 |
| unshaped-idle | upgrade | 20/20 | 6.8/7.1/7.5 | - | - | - | - | 2.0 | 20/20 |
| unshaped-idle | fallback | 20/20 | - | - | - | - | - | 3.5 | - |
| unshaped-idle | oneway | 0/20 | - | - | - | - | - | 4.1 | - |
| unshaped-idle | nopin | 20/20 | 6.8/7.1/8.2 | - | - | - | - | 2.0 | 20/20 |
| unshaped-ping10 | upgrade | 20/20 | 8.0/8.4/9.8 | 0/0/1 | 0.0 to 0.0 | 18 | - | 2.0 | 20/20 |
| unshaped-ping10 | fallback | 20/20 | - | 0/0/4 | 0.0 to 0.0 | 17 | - | 5.3 | - |
| unshaped-ping10 | oneway | 20/20 | - | 12/12/15 | 0.0 to 0.0 | 0 | - | 9.3 | - |
| unshaped-ping10 | nopin | 20/20 | 7.4/7.9/8.3 | 0/0/0 | 0.0 to 0.0 | 20 | - | 2.0 | 20/20 |
| unshaped-tcpbulk | upgrade | 20/20 | 7.4/8.0/10.9 | - | - | - | 10, 10 | 2.0 | 20/20 |
| unshaped-tcpbulk | fallback | 20/20 | - | - | - | - | 210, 220 | 5.7 | - |
| unshaped-tcpbulk | oneway | 20/20 | - | - | - | - | 630, 630 | 7.4 | - |
| unshaped-tcpbulk | nopin | 2/20 | 7.4/8.0/10.2 | - | - | - | 0, 0 | 0.8 | 2/20 |
| unshaped-udpbulk | upgrade | 20/20 | 7.6/8.0/11.5 | 8/10/15 | 0.5 to 1.4 | 0 | - | 2.0 | 20/20 |
| unshaped-udpbulk | fallback | 20/20 | - | 116/127/141 | 0.7 to 0.9 | 0 | - | 6.6 | - |
| unshaped-udpbulk | oneway | 20/20 | - | 2416/2424/2436 | 0.7 to 0.9 | 0 | - | 8.8 | - |
| unshaped-udpbulk | nopin | 20/20 | 7.3/7.5/8.5 | 0/0/0 | 0.5 to 1.1 | 20 | - | 2.0 | 20/20 |
