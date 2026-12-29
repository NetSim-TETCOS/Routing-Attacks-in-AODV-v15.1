# Routing Attacks in AODV — Attack Framework (NetSim v15.1)

A framework for studying routing attacks on AODV in NetSim v15.1 Standard. A
researcher selects and configures an attack from a settings file, runs the
grayhole worked example with one script, and compares the plot and tables
against the reference results below. Adding a new attack is one C file.

For general NetSim workspace usage (paths, licensing, building, reading
results), see `NetSim-Workspace-Guide.md`.

## What it is

- A dispatcher, `src/Simulation/AODV/AF_Framework.c`, with ten connection
  points into AODV (RREQ, RREP, data, timer, start, finish, …).
- Attack modules: `AF_Attacks.c` (blackhole, selfish, selective) and
  `AF_Attacks_Grayhole.c` (grayhole, sinkhole).
- A settings file, `ConfigSupport/AF_Settings.txt`, that selects the attack and
  its parameters. Switching attacks needs no rebuild.
- An attack log, `AF_Attack_Log.csv` (one row per attack action), written to the
  run's `log` folder and shown in the Results window, and an "AODV Attack
  Metrics" table in `Metrics.xml` / the Results window (one row per attacker).

## The attacks

| ATTACK | Forged route | Data handling |
| --- | --- | --- |
| `BLACKHOLE` | yes | drops all transit data |
| `SELFISH` | no | drops all transit data |
| `SELECTIVE` | no | drops a fraction (`DROP_PROB`) |
| `SINKHOLE` | yes | forwards all (grayhole with p = 0) |
| `GRAYHOLE` | yes | drops a fraction (`DROP_PROB`) |

## Configure an attack (no rebuild)

Edit `ConfigSupport/AF_Settings.txt` in the experiment folder. One `KEY = value`
per line; text after `#` is a comment.

| Key | Meaning |
| --- | --- |
| `ATTACK` | `GRAYHOLE`, `SINKHOLE`, `BLACKHOLE`, `SELFISH`, `SELECTIVE`, or `NONE` |
| `ATTACKER` | one line per attacker: `device id[, start s[, stop s]]` (repeat for more attackers) |
| `DROP_PROB` | drop probability 0–1 (grayhole, selective) |
| `DROP_APPS` | `ALL`, or a list of application ids to target |
| `ON_TIME_S` / `OFF_TIME_S` | attack on/off window in seconds |
| `SEQ_INCREMENT` | increment added to the forged destination sequence number |
| `FORGED_HOP_COUNT` | hop count written into the forged RREP |
| `ATTACK_LOG` | `TRUE` or `FALSE` |

Example:

```
ATTACK = GRAYHOLE
ATTACKER = 22
DROP_PROB = 0.75
```

## Run the worked example

`Scripts/grayhole_example.py` runs the grayhole example over drop probabilities
0, 0.25, 0.5, 0.75, 1.0 with five seed pairs, removes the duplicate packets
(equation 3), writes `Results/results.csv` (one row per flow per run), and makes
`Results/grayhole_delivery_vs_p.png`.

It needs Python 3 with NumPy and Matplotlib. Open the script and set the two
lines at the top:

- `WORKSPACE` — the path to this NetSim workspace (the folder that holds
  `bin_x64` and the scenario folders, e.g.
  `C:\Users\<you>\Documents\NetSim\Workspaces\Routing_Attacks_in_AODV_v15.1`).
- `LICENSE` — a floating server (`port@host`, e.g. `5053@192.168.0.4`) or the
  path to the NetSim `bin` folder for a cloud or node-locked license.

Then run it from the `Scripts` folder:

```
cd Scripts
python grayhole_example.py
```

The script runs each case in a temporary folder and writes its output to
`Results/` next to the script, so it changes nothing in the workspace.

## Reference results

Packet delivery against drop probability, duplicates removed, one attacker at
node 22, five seeds:

| Drop probability p | Delivery (%) |
| --- | --- |
| 0 (sinkhole) | 98.3 |
| 0.25 | 75.6 |
| 0.5 | 55.6 |
| 0.75 | 36.6 |
| 1.0 | 13.5 |

## Add a new attack

`AF_Template.c` (in `src/Simulation/AODV`) is already part of the AODV project — a
module with all ten hooks stubbed. In Visual Studio (NetSim's **Open Code**),
**duplicate** it to a new file, e.g. `AF_Wormhole.c`. Fill in the hooks the attack
uses (`on_rreq`, `on_rrep`, `on_data`, `on_timer`, …), register it with one
`af_register()` call, and name it in `AF_Settings.txt` (`ATTACK = YOURNAME`).
Rebuild `libAODV.dll` once (it is new code); existing attacks and scenarios are
untouched.

## Grayhole loop handling (G5)

When a forwarded data packet returns to the attacker from its own next hop — a
loop — the attacker sends a route error for that **next hop**, on a valid,
unexpired route. A route error that names the next hop invalidates the looping
routes and clears the loop. A route error that names the destination matches no
route (no route has the destination as its next hop), so it clears nothing and
the loop stays. The worked example uses the next-hop form.

## Build

From `src/Simulation`:

```
MSBuild AODV/AODV.vcxproj -t:Rebuild -p:Configuration=Release -p:Platform=x64
```

Output: `bin_x64/libAODV.dll`.

## Reference and citation

Blackhole, sinkhole, selfish and selective follow H. Ehsan and F. A. Khan,
"Malicious AODV: Implementation and Analysis of Routing Attacks in MANETs,"
IEEE TrustCom 2012. Grayhole is the framework's worked example. Cite that paper
and the NetSim release used.
