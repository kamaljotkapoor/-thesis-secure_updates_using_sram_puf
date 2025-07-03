# Thesis- Secure Updates Using Sram Puf

This project implements a secure Over-The-Air (OTA) update system for ESP32-S3 embedded devices, leveraging the unique characteristics of SRAM Physical Unclonable Functions (PUFs).


## How to use example
Make sure to list the correct file name in CMakeLists in main eg. idf_component_register(SRCS  "ota_esp32_s3_decrypt_ver2(firm).c"...

***FOLLOW THE DOCUMENTATION PROVIDED IN CODE ITSELF***

Follow detailed instructions provided specifically for this example. 

Select the instructions depending on Espressif chip installed on your development board:


- [ESP32 Getting Started Guide](https://docs.espressif.com/projects/esp-idf/en/stable/get-started/index.html)
- [ESP32-S2 Getting Started Guide](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s2/get-started/index.html)


## Folder contents

The project **Secure updates using Sram Puf** contains one source file in C language [hello_world_main.c](main/hello_world_main.c). The file is located in folder [main](main).

ESP-IDF projects are built using CMake. The project build configuration is contained in `CMakeLists.txt` files that provide set of directives and instructions describing the project's source files and targets (executable, library, or both). 

Below is short explanation of remaining files in the project folder.

```


 
├── thesis-secure_updates_using_sram_puf                 
    ├── CMakeLists.txt                          #Component make file
    ├── main
    │    ├── CMakeLists.txt                      #Component make file
    │    └── ota_esp32_s3_decrypt_ver1.c         #esp32 firmware version 1 c code       
    │    └── ota_esp32_s3_decrypt_ver2.c         #esp32 firmware version 2 c code 
    │    └── firm_v1.bin                         #esp32 firmware version 1 binary 
    │    └── firm_v2.bin                         #esp32 firmware version 2 binary
    │    └── certs                                   #certificates for firmware verification   
    │       └── esp32_app_signing_public_key.pem    #public key
    │       └── prvtkey.pem                         #private key
    │       └── servercert.pem                      #certificate
    │      
    │                
    │
    ├── ota_server_pc + keys
    │   ├── ota_server_pc.c                        #pc server for ota updates
    │   └──  keys                                #keys for firmware signing
    │
    │
    ├── subproject
    │     ├── CMakeLists                           #Component make file
    │     ├── components/micro-ecc                          
    │     ├── path for bootloader_start.c in espidf.txt
    │     └── main 
    │        ├── bootloader_start.c                 #Custom bootloader file identifying stable Sram via(word baesd TMV)
    │        ├── CMakeLists.txt                     #Component make file
    │        ├── bootloader_hooks.h          
    │        └── ld
    ├── sram_extract.c                              #Sram Extraction Code Used for characterization
    
                         
```

For more information on structure and contents of ESP-IDF projects, please refer to Section [Build System](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-guides/build-system.html) of the ESP-IDF Programming Guide.

## Troubleshooting

* Program upload failure

    * Hardware connection is not correct: run `idf.py -p PORT monitor`, and reboot your board to see if there are any output logs.
    * The baud rate for downloading is too high: lower your baud rate in the `menuconfig` menu, and try again.

## Technical support and feedback

Please use the following feedback channels:

* For technical queries, go to the [esp32.com](https://esp32.com/) forum
* For a feature request or bug report, create a [GitHub issue](https://github.com/espressif/esp-idf/issues)

We will get back to you as soon as possible.
=======
# thesis-secure_updates_using_sram_puf



## Getting started

To make it easy for you to get started with GitLab, here's a list of recommended next steps.

Already a pro? Just edit this README.md and make it your own. Want to make it easy? [Use the template at the bottom](#editing-this-readme)!

## Add your files

- [ ] [Create](https://docs.gitlab.com/ee/user/project/repository/web_editor.html#create-a-file) or [upload](https://docs.gitlab.com/ee/user/project/repository/web_editor.html#upload-a-file) files
- [ ] [Add files using the command line](https://docs.gitlab.com/topics/git/add_files/#add-files-to-a-git-repository) or push an existing Git repository with the following command:

```
cd existing_repo
git remote add origin https://git.fim.uni-passau.de/kapoor/thesis-secure_updates_using_sram_puf.git
git branch -M main
git push -uf origin main
```

## Integrate with your tools

- [ ] [Set up project integrations](https://git.fim.uni-passau.de/kapoor/thesis-secure_updates_using_sram_puf/-/settings/integrations)

## Collaborate with your team

- [ ] [Invite team members and collaborators](https://docs.gitlab.com/ee/user/project/members/)
- [ ] [Create a new merge request](https://docs.gitlab.com/ee/user/project/merge_requests/creating_merge_requests.html)
- [ ] [Automatically close issues from merge requests](https://docs.gitlab.com/ee/user/project/issues/managing_issues.html#closing-issues-automatically)
- [ ] [Enable merge request approvals](https://docs.gitlab.com/ee/user/project/merge_requests/approvals/)
- [ ] [Set auto-merge](https://docs.gitlab.com/user/project/merge_requests/auto_merge/)

## Test and Deploy

Use the built-in continuous integration in GitLab.

- [ ] [Get started with GitLab CI/CD](https://docs.gitlab.com/ee/ci/quick_start/)
- [ ] [Analyze your code for known vulnerabilities with Static Application Security Testing (SAST)](https://docs.gitlab.com/ee/user/application_security/sast/)
- [ ] [Deploy to Kubernetes, Amazon EC2, or Amazon ECS using Auto Deploy](https://docs.gitlab.com/ee/topics/autodevops/requirements.html)
- [ ] [Use pull-based deployments for improved Kubernetes management](https://docs.gitlab.com/ee/user/clusters/agent/)
- [ ] [Set up protected environments](https://docs.gitlab.com/ee/ci/environments/protected_environments.html)

***

# Editing this README

When you're ready to make this README your own, just edit this file and use the handy template below (or feel free to structure it however you want - this is just a starting point!). Thanks to [makeareadme.com](https://www.makeareadme.com/) for this template.

## Suggestions for a good README

Every project is different, so consider which of these sections apply to yours. The sections used in the template are suggestions for most open source projects. Also keep in mind that while a README can be too long and detailed, too long is better than too short. If you think your README is too long, consider utilizing another form of documentation rather than cutting out information.

## Name
Secure updates Using Sram Puf

## Description

Key components of this Secure Upates System to ESP32 S3 devkit C1 Wroom1 N8R2 and their functions include:


Custom Bootloader (bootloader_start.c): This component is responsible for reading contiguous blocks of SRAM and applying a "Temporal Majority Voting (TMV)" process over multiple boot cycles to extract stable, unique device-specific data. This stable SRAM data is then stored in flash for future use, forming a "unique device fingerprint".

PC-based OTA Server (ota_server_pc.c): This desktop application handles the server-side operations. It fetches the stable SRAM data from the ESP32, uses it for cryptographic key derivation, and then AES-256-CBC encrypts the firmware. Additionally, it digitally signs the firmware using a private key and pushes the encrypted and signed updates to the ESP32 over HTTPS.

ESP32-S3 Firmware (ota_esp32_s3_decrypt_ver1(firm).c): Running on the ESP32, this firmware manages Wi-Fi connectivity (both Access Point and Station modes), a web server for relay control, and the secure OTA update logic. Crucially, it re-derives the AES decryption key using its local stable SRAM data and the public helper data received from the PC server. It also verifies the digital signature of the incoming firmware. The update is only successfully decrypted and applied if the derived keys match and the signature is valid, ensuring firmware authenticity and integrity tied to the device's unique SRAM PUF fingerprint.

In essence, the system ensures that firmware updates are encrypted and authenticated specifically for each device using its inherent, unclonable characteristics derived from SRAM, providing a robust security mechanism against unauthorized updates.


## Badges
On some READMEs, you may see small images that convey metadata, such as whether or not all the tests are passing for the project. You can use Shields to add some to your README. Many services also have instructions for adding a badge.

## Visuals
Depending on what you are making, it can be a good idea to include screenshots or even a video (you'll frequently see GIFs rather than actual videos). Tools like ttygif can help, but check out Asciinema for a more sophisticated method.

## Installation
Within a particular ecosystem, there may be a common way of installing things, such as using Yarn, NuGet, or Homebrew. However, consider the possibility that whoever is reading your README is a novice and would like more guidance. Listing specific steps helps remove ambiguity and gets people to using your project as quickly as possible. If it only runs in a specific context like a particular programming language version or operating system or has dependencies that have to be installed manually, also add a Requirements subsection.

## Usage
Use examples liberally, and show the expected output if you can. It's helpful to have inline the smallest example of usage that you can demonstrate, while providing links to more sophisticated examples if they are too long to reasonably include in the README.

## Support
Tell people where they can go to for help. It can be any combination of an issue tracker, a chat room, an email address, etc.

## Roadmap
If you have ideas for releases in the future, it is a good idea to list them in the README.

## Contributing
State if you are open to contributions and what your requirements are for accepting them.

For people who want to make changes to your project, it's helpful to have some documentation on how to get started. Perhaps there is a script that they should run or some environment variables that they need to set. Make these steps explicit. These instructions could also be useful to your future self.

You can also document commands to lint the code or run tests. These steps help to ensure high code quality and reduce the likelihood that the changes inadvertently break something. Having instructions for running tests is especially helpful if it requires external setup, such as starting a Selenium server for testing in a browser.

## Authors and acknowledgment
Show your appreciation to those who have contributed to the project.

## License
For open source projects, say how it is licensed.

## Project status
If you have run out of energy or time for your project, put a note at the top of the README saying that development has slowed down or stopped completely. Someone may choose to fork your project or volunteer to step in as a maintainer or owner, allowing your project to keep going. You can also make an explicit request for maintainers.
>>>>>>> 27dc8ee73a4a08ed3d2ffeb0011ad54dc932c5a2
