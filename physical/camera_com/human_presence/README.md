# `human_presence`: camera person detector

A standalone OpenCV DNN (MobileNet-SSD) person detector for the `CAMERA_PERSON` method of the `HUMAN_PRESENCE` check. It captures one frame from the Raspberry Pi camera and reports whether a person is present, as one line the C endpoint parses:

```text
PERSON present=<0|1> count=<n> confidence=<max, 3dp>
```

## What a `HUMAN_PRESENCE` pass means

The robot example (`examples/physical_presence/robot.c`) uses `HUMAN_PRESENCE` as a safety check: its action may proceed only when **no** person is detected (`present=0`), and a detected person fails the check.

The detector cannot tell an empty scene from one it cannot see: a covered lens or a dark or badly exposed frame also reads as `present=0`, so the check passes. This is a known limitation; keep the camera's view clear and lit.

## Setup (Raspberry Pi)

Run these from `physical/camera_com/human_presence/`: `detect.py` looks for the model files in `models/` next to it. The download is pinned to one commit of the third-party repository and checked against known hashes.

```bash
sudo apt-get install -y python3-opencv
mkdir -p models && cd models
curl -fsSLO https://raw.githubusercontent.com/djmv/MobilNet_SSD_opencv/5bf2f3e157d6b84d3918d5b6c43cbeacbdc9c1c3/MobileNetSSD_deploy.prototxt
curl -fsSLO https://raw.githubusercontent.com/djmv/MobilNet_SSD_opencv/5bf2f3e157d6b84d3918d5b6c43cbeacbdc9c1c3/MobileNetSSD_deploy.caffemodel
echo "e781559c4f5beaec2a486ccd952af5b6fa408e9498761bf5f4fb80b4e9f0d25e  MobileNetSSD_deploy.prototxt" | sha256sum -c
echo "761c86fbae3d8361dd454f7c740a964f62975ed32f4324b8b85994edec30f6af  MobileNetSSD_deploy.caffemodel" | sha256sum -c
```

## Usage

Run from `physical/camera_com/`, so the package is importable. This is how the robot runs it:

```bash
cd physical/camera_com   # from the sst-c-api root
python3 -m human_presence --capture                        # capture and detect
python3 -m human_presence --image frame.jpg                # run on an existing image
python3 -m human_presence --capture --min-confidence 0.6
```
