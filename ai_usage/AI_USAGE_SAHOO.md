# AI Usage Description

## Tool/model and date

ChatGPT (OpenAI), November–December 2026.

## Purpose

AI was used to assist with implementing and debugging the dataset collection and feature extraction components of the research project.

## AI Conversation Log File

* AI\_LOG\_SAHOO.html

## AI Conversation Link

- https://chatgpt.com/share/6b15e41e-fddc-83e9-9509-bc5c0cdbe9f3

## What I used

I used AI assistance for the following:

- Developing and troubleshooting scripts for automated network traffic collection.

- Developing validation methods for benign, scanning, and port-knocking traffic captures.

- Reviewing the feature extraction implementation and adapting it to the final dataset structure.

- Developing automated tests to verify dataset integrity and feature reproducibility.

- Troubleshooting metadata inconsistencies and standardizing run identifiers.

- Organizing the GitHub repository and dataset release.

## What I changed

I evaluated AI suggestions throughout the implementation process and adjusted them based on our project's goals and available resources.

- I identified the need for multiple source IP addresses during the initial collection process, which led to the use of IP aliasing.

- I changed the collection approach to prioritize independently collected traffic captures rather than relying on artificially segmented traffic.

- I expanded the dataset to include additional historical benign and scanning hard cases.

- I requested the removal of redundant files, outdated scripts, and intermediate datasets to improve repository organization.

- I standardized metadata fields and run identifiers to improve compatibility with the machine learning component while preserving original identifiers through a mapping file.

## How I tested it

I executed the suggested commands and scripts in the virtual machine environment and examined their outputs before proceeding with subsequent implementation steps.

The final dataset was validated through the following checks:

- Verified the integrity of all 949 PCAP captures.

- Confirmed that no duplicate PCAP files were present.

- Verified that 946 feature records contained 29 predictive features without missing or infinite feature values.

- Checked consistency between metadata, feature records, validation records, and PCAP filenames.

- Executed 23 automated tests, all of which passed.

- Regenerated features from the final PCAP files and confirmed numerical equivalence with the existing feature dataset.

- Used SHA256 checksums to verify file integrity and successful file transfers.

## One error, limitation, or rejected suggestion

Towards the beginning of network capture collection, I noticed that ChatGPT was making an error in the process. ChatGPT was trying to recreate a provided simulated dataset rather than simply using the simulated dataset as a reference for formatting. I pointed out the error in the middle of the process, and had it change its approach so that the collection process was valid. 


