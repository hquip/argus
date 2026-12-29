#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

namespace report {

class Exporter {
public:
    void archive(const std::string& name) {
        std::string cmd = "tar czf /tmp/report.tgz " + name;
        std::system(cmd.c_str());
    }
};

}

int main() {
    std::string name;
    std::cin >> name;
    report::Exporter exporter;
    exporter.archive(name);

    std::string path;
    std::getline(std::cin, path);
    std::ifstream in("/var/reports/" + path);
    return 0;
}
