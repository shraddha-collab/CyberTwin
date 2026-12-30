# AI network security with a digital twin

## Run
    pip install -r requirements.txt
    python train.py
    streamlit run app.py

## Who owns what
| Member | Part | Files |
|---|---|---|
| 1 | Wireshark capture | CSV export |
| 2 | Machine learning | features.py, train.py |
| 3 | Digital twin | twin.py |
| 4 | Dashboard | app.py |

## For the Wireshark member
File > Export Packet Dissections > As CSV. Keep the default columns:
No., Time, Source, Destination, Protocol, Length, Info.

## Say this honestly in your report
- The models are trained on simulated traffic, so test scores are very high and
  do not show real-world accuracy. Real captures may give false alarms.
- Only port scan, SYN flood and UDP flood are learned. ICMP and other attacks are not.
- "Block attacker" assumes the attacker's IP is already known.
- The defences act only inside the simulation.

****Project has been successfully completed by 
Istuti Arora 
Sanjana Kumari 
Shraddha Singh
Swarna Samriddhi
