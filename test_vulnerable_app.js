const AWS_KEY = process.env.AWS_KEY;
const GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";
const GITHUB_TOKEN = process.env.GITHUB_TOKEN;

function renderUserInput(userInput) {
    document.getElementById("output").innerHTML = userInput;
    eval("console.log('" + userInput + "')");
}

const { exec } = require('child_process');
function runCommand(userCmd) {
    exec("ping -c 1 " + userCmd);
}

function fetchPublicData() {
    const randomVal = Math.random();
    const url = "http://api.insecure-endpoint.com/data?token=" + randomVal;
    console.log("Fetching password: " + AWS_KEY);
    return url;
}
